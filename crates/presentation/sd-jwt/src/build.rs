// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_jwk::Jwk;
use envelopes_jwt::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};

use identity_presentation_vp_core::model::SdJwtVcPresentation;
use reallyme_credential::committed::model::SubjectPrivateBundle;
use reallyme_crypto::sha2::digest as sha2_256_digest;
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonValue,
};
use reallyme_ssi_proto::generated::proto::identity::credential::v1::ClaimOpeningView;
use zeroize::Zeroizing;

use crate::error::SdJwtVpError;

/// Transaction-binding inputs for the legacy ReallyMe Merkle envelope.
///
/// These values are carried in the key binding JWT payload so verifiers can validate
/// request/response binding (nonce, audience, and issue time). Cloning copies only
/// borrowed references; their owner retains responsibility for cleanup.
#[derive(Clone)]
pub struct KbJwtBindingInput<'a> {
    /// OpenID4VP nonce (string as received in the authorization request).
    pub nonce: &'a str,
    /// Expected audience (typically the normalized OpenID4VP client_id).
    pub aud: &'a str,
    /// JWT issued-at (unix seconds).
    pub iat_unix: u64,
}

impl core::fmt::Debug for KbJwtBindingInput<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KbJwtBindingInput([REDACTED])")
    }
}

/// Build an SD-JWT VC presentation using an issuer-signed SD-JWT.
///
/// This function:
/// - DOES NOT create or sign the SD-JWT
/// - ONLY selects disclosures from the subject bundle
///
/// Inputs:
/// - `bundle`: holder’s SubjectPrivateBundle
/// - `issuer_sd_jwt`: issuer-signed SD-JWT VC (compact JWS)
/// - `disclose_paths`: claim paths to disclose
pub fn build_sd_jwt_presentation(
    bundle: &SubjectPrivateBundle,
    issuer_sd_jwt: String,
    disclose_paths: &[String],
) -> Result<SdJwtVcPresentation, SdJwtVpError> {
    let mut issuer_sd_jwt = Zeroizing::new(issuer_sd_jwt);
    let envelope_hash = Zeroizing::new(
        <[u8; 32]>::try_from(bundle.envelope_hash.as_slice())
            .map_err(|_| SdJwtVpError::InvalidBundle)?,
    );

    let mut disclosures = Zeroizing::new(Vec::<String>::new());

    for path in disclose_paths {
        let opening = bundle
            .claims
            .iter()
            .find(|c| &c.claim_path == path)
            .ok_or(SdJwtVpError::ClaimNotFound)?;

        let wire = ClaimOpeningView {
            claim_path: &opening.claim_path,
            salt: &opening.salt,
            value: &opening.value,
            index: opening.index,
            merkle_path: opening.merkle_path.iter().map(Vec::as_slice).collect(),
        };
        disclosures.push(crate::legacy_disclosure::encode_opening(&wire)?);
    }

    Ok(SdJwtVcPresentation {
        sd_jwt: core::mem::take(&mut *issuer_sd_jwt),
        disclosures: core::mem::take(&mut *disclosures),
        kb_jwt: None,
        vct: None,
        envelope_hash: Some(*envelope_hash),
    })
}

/// Build a legacy ReallyMe Merkle-envelope presentation with a key-binding JWT.
///
/// This does not compute the RFC 9901 serialized-presentation `sd_hash` and is
/// therefore not the builder used by the OpenID4VP conformance path.
/// The compatibility payload carries these transaction-binding claims:
/// - `nonce`
/// - `aud`
/// - `iat`
pub fn build_sd_jwt_presentation_with_kb_binding(
    bundle: &SubjectPrivateBundle,
    issuer_sd_jwt: String,
    disclose_paths: &[String],
    holder_jwk: &Jwk,
    holder_private_key: &[u8],
    binding: KbJwtBindingInput<'_>,
) -> Result<SdJwtVcPresentation, SdJwtVpError> {
    let mut issuer_sd_jwt = Zeroizing::new(issuer_sd_jwt);
    if binding.aud.is_empty() || binding.nonce.is_empty() || binding.iat_unix == 0 {
        return Err(SdJwtVpError::Crypto);
    }
    let envelope_hash = Zeroizing::new(
        <[u8; 32]>::try_from(bundle.envelope_hash.as_slice())
            .map_err(|_| SdJwtVpError::InvalidBundle)?,
    );

    let mut pres =
        build_sd_jwt_presentation(bundle, core::mem::take(&mut *issuer_sd_jwt), disclose_paths)?;
    let disclosure_set_hash = canonical_disclosure_set_hash(&pres.disclosures)?;
    let payload = crate::legacy_binding::key_binding_payload(
        envelope_hash.as_ref(),
        disclosure_set_hash.as_bytes(),
        binding.aud,
        binding.nonce,
        binding.iat_unix,
    )?;
    let json = identity_core_primitives::encode_json::encode_guarded_json(&payload.generated())
        .map_err(|_| SdJwtVpError::Serialization)?;
    let raw: &serde_json::value::RawValue =
        serde_json::from_slice(&json).map_err(|_| SdJwtVpError::Serialization)?;

    let kb_jwt = encode_signed_jwt_with_header_options(
        &raw,
        holder_jwk,
        holder_private_key,
        &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_owned())),
    )
    .map_err(|error| {
        SdJwtVpError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            (SdJwtVpError::Crypto).into(),
        ))
    })?;

    pres.kb_jwt = Some(kb_jwt);
    Ok(pres)
}

pub(crate) fn canonical_disclosure_set_hash(
    disclosures: &[String],
) -> Result<reallyme_crypto::sha2::Sha2_256Digest, SdJwtVpError> {
    let mut ordered = disclosures.iter().map(String::as_str).collect::<Vec<_>>();
    ordered.sort_unstable();
    if ordered
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left == right))
    {
        return Err(SdJwtVpError::DisclosureSetMismatch);
    }
    let mut values = LegacyJsonArray::default();
    values.values = ordered
        .into_iter()
        .map(|value| {
            LegacyJsonValue::default().with_kind(Kind::StringValue(value.to_owned().into()))
        })
        .collect();
    let generated = LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(values)));
    let encoded = identity_core_primitives::encode_json::encode_guarded_json(&generated)
        .map_err(|_| SdJwtVpError::Serialization)?;
    Ok(sha2_256_digest(&encoded))
}

#[cfg(test)]
#[path = "build_protocol_wire_vector_tests.rs"]
mod protocol_wire_vector_tests;
