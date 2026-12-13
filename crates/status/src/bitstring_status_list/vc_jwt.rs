// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ES256 VC JWT authentication and projection for one-bit status lists.

use iri_string::types::UriStr;
use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_jose::jwt::{
    decode_verify_jwt_claims_json_signature_only_with_header_validation, JwtHeaderValidationOptions,
};
use reallyme_ssi_proto::{
    generated::{
        legacy_json::__buffa::oneof::legacy_json_value::Kind,
        legacy_token_status::{BitstringVcJwtCredential, BitstringVcJwtListCredential},
    },
    upstream_failure::UpstreamFailure,
    GuardedJsonString,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::verify::{parse_index, MAX_URL_BYTES};
use super::{
    AuthenticatedBitstringStatusList, BitstringCredentialProofError, BitstringStatusListEntry,
    BitstringStatusListFreshness, BitstringStatusListProofVerifier, MAX_BITSTRING_CREDENTIAL_BYTES,
};
use BitstringCredentialProofError::{MalformedCredential, UntrustedCredential};

/// Media type for the supported VC JWT wire format.
pub const BITSTRING_VC_JWT_MEDIA_TYPE: &str = "application/vc+jwt";
const VC_JWT_TYPE: &str = "vc+jwt";
const VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
const VC_TYPE: &str = "VerifiableCredential";
const ENTRY_TYPE: &str = "BitstringStatusListEntry";
const LIST_TYPE: &str = "BitstringStatusListCredential";
const SUBJECT_TYPE: &str = "BitstringStatusList";

/// A caller-configured issuer and its authorized P-256 verification key.
#[derive(Clone, Copy)]
pub struct BitstringVcJwtIssuer<'a> {
    /// Exact issuer URI expected in the signed VC payload.
    pub issuer: &'a str,
    /// Trusted SEC1 public key. Key material from the JWT is never used.
    pub public_key_sec1: &'a [u8],
}

/// Owns the signed status fields extracted from a verified VC JWT.
pub struct AuthenticatedBitstringVcJwtEntry {
    list_url: Option<Url>,
    purpose: &'static str,
    index: Zeroizing<String>,
    status_size: Option<u8>,
}

impl AuthenticatedBitstringVcJwtEntry {
    /// Borrow the authenticated input for `verify_bitstring_status_list`.
    ///
    /// # Errors
    ///
    /// Returns a malformed credential error after explicit zeroization.
    pub fn as_entry(&self) -> Result<BitstringStatusListEntry<'_>, BitstringCredentialProofError> {
        Ok(BitstringStatusListEntry {
            list_url: self.list_url.as_ref().ok_or(MalformedCredential)?,
            purpose: self.purpose,
            index: self.index.as_str(),
            status_size: self.status_size,
            messages: None,
        })
    }
}

impl Zeroize for AuthenticatedBitstringVcJwtEntry {
    fn zeroize(&mut self) {
        if let Some(url) = self.list_url.take() {
            String::from(url).zeroize();
        }
        self.index.zeroize();
        self.purpose = "";
        self.status_size = None;
    }
}

impl Drop for AuthenticatedBitstringVcJwtEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AuthenticatedBitstringVcJwtEntry {}

/// Verify a directly signed VCDM 2.0 VC JWT and project its status entry.
///
/// This profile requires ES256, a protected `vc+jwt` type, the base VCDM 2.0
/// context, a single subject object, one status entry, and an explicit
/// `validFrom` and `validUntil`. The entry must be one-bit revocation or
/// suspension and identify a canonical HTTPS list URL. The caller provides
/// issuer authorization and a trusted time for the containing credential.
///
/// # Errors
///
/// Rejects untrusted signatures or issuers, invalid validity windows and
/// status fields outside the supported profile.
pub fn verify_bitstring_vc_jwt_entry(
    secured_credential: &[u8],
    issuer: BitstringVcJwtIssuer<'_>,
    now: OffsetDateTime,
) -> Result<AuthenticatedBitstringVcJwtEntry, BitstringCredentialProofError> {
    let claims: BitstringVcJwtCredential = authenticated_claims(secured_credential, issuer)?;
    let _valid_until = validate_vc(
        claims.context.as_ref(),
        claims.types.as_ref(),
        claims.issuer.as_ref(),
        claims.valid_from.as_ref(),
        claims.valid_until.as_ref(),
        issuer,
        now,
    )?;
    if claims.types.iter().any(|value| value.as_ref() == LIST_TYPE)
        || !matches!(
            claims.credential_subject.kind.as_ref(),
            Some(Kind::ObjectValue(subject)) if !subject.members.is_empty()
        )
    {
        return Err(MalformedCredential);
    }
    optional_uri(claims.id.as_ref())?;
    let entry = claims
        .credential_status
        .as_option()
        .ok_or(MalformedCredential)?;
    if entry.entry_type.as_ref() != ENTRY_TYPE {
        return Err(MalformedCredential);
    }
    optional_uri(entry.id.as_ref())?;
    let purpose = purpose(entry.status_purpose.as_ref())?;
    let status_size = one_bit(entry.status_size)?;
    parse_index(entry.status_list_index.as_ref()).map_err(|_| MalformedCredential)?;
    let url = canonical_list_url(entry.status_list_credential.as_ref())?;

    Ok(AuthenticatedBitstringVcJwtEntry {
        list_url: Some(url),
        purpose,
        index: Zeroizing::new(entry.status_list_index.as_ref().to_owned()),
        status_size,
    })
}

/// A list proof verifier for a configured exact HTTPS URL and issuer key.
///
/// It authenticates ES256 VCDM 2.0 list credentials at the supplied time. It
/// requires the signed credential ID to equal the URL and derives all status
/// claims from that authenticated payload. The list must use the base VCDM
/// context and one-bit revocation or suspension. Retrieval is caller owned.
pub struct BitstringVcJwtListVerifier<'a> {
    /// Exact HTTPS list URL for which the issuer is authorized.
    pub list_url: &'a Url,
    /// Authorized issuer and key for this URL.
    pub issuer: BitstringVcJwtIssuer<'a>,
    /// Trusted time for assessing the signed validity window.
    pub now: OffsetDateTime,
}

impl BitstringStatusListProofVerifier for BitstringVcJwtListVerifier<'_> {
    fn verify_status_list_credential(
        &self,
        list_url: &Url,
        secured_credential: &[u8],
    ) -> Result<AuthenticatedBitstringStatusList, BitstringCredentialProofError> {
        self.verify_status_list_credential_with_freshness(list_url, secured_credential)
            .map(|(list, _)| list)
    }

    fn verify_status_list_credential_with_freshness(
        &self,
        list_url: &Url,
        secured_credential: &[u8],
    ) -> Result<
        (
            AuthenticatedBitstringStatusList,
            Option<BitstringStatusListFreshness>,
        ),
        BitstringCredentialProofError,
    > {
        if list_url != self.list_url {
            return Err(UntrustedCredential);
        }
        validate_https_list_url(list_url)?;
        let claims: BitstringVcJwtListCredential =
            authenticated_claims(secured_credential, self.issuer)?;
        let valid_until = validate_vc(
            claims.context.as_ref(),
            claims.types.as_ref(),
            claims.issuer.as_ref(),
            claims.valid_from.as_ref(),
            claims.valid_until.as_ref(),
            self.issuer,
            self.now,
        )?;
        if claims.id.as_ref() != list_url.as_str() {
            return Err(UntrustedCredential);
        }
        let subject = claims
            .credential_subject
            .as_option()
            .ok_or(MalformedCredential)?;
        if !claims.types.iter().any(|value| value.as_ref() == LIST_TYPE)
            || subject.subject_type.as_ref() != SUBJECT_TYPE
        {
            return Err(MalformedCredential);
        }
        optional_uri(subject.id.as_ref())?;
        let purpose = purpose(subject.status_purpose.as_ref())?;
        let status_size = one_bit(subject.status_size)?;
        Ok((
            AuthenticatedBitstringStatusList {
                id: Some(Zeroizing::new(claims.id.as_ref().to_owned())),
                purposes: vec![Zeroizing::new(purpose.to_owned())],
                status_size,
                messages: None,
                encoded_list: Zeroizing::new(subject.encoded_list.as_ref().to_owned()),
            },
            Some(BitstringStatusListFreshness {
                valid_until,
                ttl_millis: subject.ttl,
            }),
        ))
    }
}

fn authenticated_claims<T: serde::de::DeserializeOwned>(
    secured: &[u8],
    issuer: BitstringVcJwtIssuer<'_>,
) -> Result<T, BitstringCredentialProofError> {
    if secured.len() > MAX_BITSTRING_CREDENTIAL_BYTES || UriStr::new(issuer.issuer).is_err() {
        return Err(MalformedCredential);
    }
    let jwt = core::str::from_utf8(secured).map_err(|_| MalformedCredential)?;
    let jwk = Jwk::Ec(
        p256_public_key_to_jwk(
            issuer.public_key_sec1,
            JwkOptions {
                alg: true,
                use_sig: true,
                use_enc: false,
                kid: None,
            },
        )
        .map_err(|error| {
            BitstringCredentialProofError::Upstream(UpstreamFailure::crypto(
                error.reason(),
                UntrustedCredential.into(),
            ))
        })?,
    );
    let payload = decode_verify_jwt_claims_json_signature_only_with_header_validation(
        jwt,
        &jwk,
        issuer.public_key_sec1,
        &JwtHeaderValidationOptions::new(false, false, &[VC_JWT_TYPE]),
    )
    .map_err(|error| {
        BitstringCredentialProofError::Upstream(UpstreamFailure::jose(
            error.reason(),
            UntrustedCredential.into(),
        ))
    })?;
    serde_json::from_slice(&payload).map_err(|_| MalformedCredential)
}

fn validate_vc(
    context: &[GuardedJsonString],
    types: &[GuardedJsonString],
    signed_issuer: &str,
    valid_from: &str,
    valid_until: &str,
    issuer: BitstringVcJwtIssuer<'_>,
    now: OffsetDateTime,
) -> Result<OffsetDateTime, BitstringCredentialProofError> {
    if signed_issuer != issuer.issuer {
        return Err(UntrustedCredential);
    }
    if !context.iter().map(AsRef::<str>::as_ref).eq([VC_CONTEXT])
        || !types.iter().any(|value| value.as_ref() == VC_TYPE)
        || types.iter().any(|value| value.as_ref().is_empty())
        || types
            .iter()
            .map(AsRef::<str>::as_ref)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != types.len()
    {
        return Err(MalformedCredential);
    }
    let from = OffsetDateTime::parse(valid_from, &Rfc3339).map_err(|_| MalformedCredential)?;
    let until = OffsetDateTime::parse(valid_until, &Rfc3339).map_err(|_| MalformedCredential)?;
    if from >= until {
        return Err(MalformedCredential);
    }
    if now < from || now >= until {
        return Err(UntrustedCredential);
    }
    Ok(until)
}

fn optional_uri(value: Option<&GuardedJsonString>) -> Result<(), BitstringCredentialProofError> {
    if value.is_some_and(|uri| UriStr::new(uri.as_ref()).is_err()) {
        return Err(MalformedCredential);
    }
    Ok(())
}

fn purpose(value: &str) -> Result<&'static str, BitstringCredentialProofError> {
    match value {
        "revocation" => Ok("revocation"),
        "suspension" => Ok("suspension"),
        _ => Err(MalformedCredential),
    }
}

fn one_bit(size: Option<u32>) -> Result<Option<u8>, BitstringCredentialProofError> {
    match size {
        None => Ok(None),
        Some(1) => Ok(Some(1)),
        _ => Err(MalformedCredential),
    }
}

fn canonical_list_url(value: &str) -> Result<Url, BitstringCredentialProofError> {
    if value.len() > MAX_URL_BYTES {
        return Err(MalformedCredential);
    }
    let url = Url::parse(value).map_err(|_| MalformedCredential)?;
    if url.as_str() != value || validate_https_list_url(&url).is_err() {
        String::from(url).zeroize();
        return Err(MalformedCredential);
    }
    Ok(url)
}

fn validate_https_list_url(url: &Url) -> Result<(), BitstringCredentialProofError> {
    if url.as_str().len() > MAX_URL_BYTES
        || url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(MalformedCredential);
    }
    Ok(())
}
