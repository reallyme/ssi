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

include!("generated/vc_jwt_symbols_api.rs");
const VC_JWT_TYPE: &str = "vc+jwt";
const VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
const VC_TYPE: &str = "VerifiableCredential";
const ENTRY_TYPE: &str = "BitstringStatusListEntry";
const LIST_TYPE: &str = "BitstringStatusListCredential";
const SUBJECT_TYPE: &str = "BitstringStatusList";

include!("generated/vc_jwt_models_api.rs");

include!("generated/vc_jwt_methods_api.rs");

impl AuthenticatedBitstringVcJwtEntry {
    fn as_entry_impl(&self) -> Result<BitstringStatusListEntry<'_>, BitstringCredentialProofError> {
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

include!("generated/vc_jwt_operations_api.rs");

fn verify_bitstring_vc_jwt_entry_impl(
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

fn authenticated_claims<T: buffa::Message + serde::de::DeserializeOwned>(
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
    buffa::DecodeOptions::default()
        .with_max_message_size(MAX_BITSTRING_CREDENTIAL_BYTES)
        .decode_json_from_slice(&payload)
        .map_err(|_| MalformedCredential)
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
