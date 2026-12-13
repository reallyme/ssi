// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_jose::api::contract::JoseJwsTransportCharacterPolicy;
use reallyme_jose::jwt::MAX_COMPACT_JWT_BYTES;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use serde_json::Value;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::frame_compact_jwt::frame_compact_jwt;
use crate::sensitive::JsonOwner;
use crate::{parse_sd_jwt_compact, SdJwtEnvelopeError, MAX_SD_JWT_EXPECTED_CLAIM_BYTES};

/// Unauthenticated routing information for a deployment's trust and status resolvers.
/// Every value remains attacker-controlled until the credential is verified.
#[derive(ZeroizeOnDrop)]
pub struct UnverifiedSdJwtCredentialSelectors {
    issuer: Zeroizing<String>,
    key_id: Option<Zeroizing<String>>,
    credential_type: Zeroizing<String>,
    status: Option<JsonOwner>,
}

impl UnverifiedSdJwtCredentialSelectors {
    /// The issuer identifier claimed by the payload (`iss`).
    #[must_use]
    pub fn issuer(&self) -> &str {
        self.issuer.as_str()
    }

    /// The optional key identifier claimed by the protected header (`kid`).
    #[must_use]
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_ref().map(|key_id| key_id.as_str())
    }

    /// The credential type identifier claimed by the payload (`vct`).
    #[must_use]
    pub fn credential_type(&self) -> &str {
        self.credential_type.as_str()
    }

    /// The optional status object claimed by the payload.
    #[must_use]
    pub fn status(&self) -> Option<&Value> {
        self.status.as_deref()
    }
}

impl fmt::Debug for UnverifiedSdJwtCredentialSelectors {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UnverifiedSdJwtCredentialSelectors([REDACTED])")
    }
}

/// Read bounded routing selectors from a compact SD-JWT credential.
///
/// Use these selectors only within deployment-controlled resolution policy.
/// Authenticate the original compact credential with [`crate::verify_sd_jwt_credential`]
/// before accepting claims or status evidence. Status resolution must bind its
/// evidence to the authenticated status claim.
///
/// # Errors
///
/// Returns [`SdJwtEnvelopeError`] for invalid compact framing, malformed or
/// ambiguous JSON, missing or invalid selectors, or exceeded resource limits.
pub fn read_unverified_sd_jwt_credential_selectors(
    compact: &str,
) -> Result<UnverifiedSdJwtCredentialSelectors, SdJwtEnvelopeError> {
    let compact = parse_sd_jwt_compact(compact)?;
    if compact.issuer_signed_jwt.len() > MAX_COMPACT_JWT_BYTES {
        return Err(SdJwtEnvelopeError::InputTooLarge);
    }
    let context = SdJwtEnvelopeError::InvalidIssuerJwt;
    let parts = frame_compact_jwt(
        &compact.issuer_signed_jwt,
        JoseJwsTransportCharacterPolicy::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_ASCII,
        context,
    )?;
    if parts.signature().is_empty() {
        return Err(context);
    }

    let header = decode_object(parts.protected_header())?;
    let mut payload = decode_object(parts.payload())?;
    let issuer = selector(payload.get("iss").ok_or(context)?)?;
    let key_id = header.get("kid").map(selector).transpose()?;
    let credential_type = selector(payload.get("vct").ok_or(context)?)?;
    // Move the status value into its own wiping owner before discarding the
    // rest of the payload, which may include unrelated plaintext claims.
    let status = payload
        .get_mut("status")
        .map(|value| {
            if !value.is_object() {
                return Err(context);
            }
            Ok(JsonOwner::new(value.take()))
        })
        .transpose()?;
    Ok(UnverifiedSdJwtCredentialSelectors {
        issuer,
        key_id,
        credential_type,
        status,
    })
}

fn decode_object(encoded: &str) -> Result<JsonOwner, SdJwtEnvelopeError> {
    let context = SdJwtEnvelopeError::InvalidIssuerJwt;
    let json = Zeroizing::new(base64url_to_bytes(encoded).map_err(|error| {
        SdJwtEnvelopeError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            context.into(),
        ))
    })?);
    let value: JsonOwner = reallyme_codec::json::from_slice(&json, None).map_err(|error| {
        SdJwtEnvelopeError::Upstream(UpstreamFailure::codec(error.reason(), context.into()))
    })?;
    if !value.is_object() {
        return Err(context);
    }
    Ok(value)
}

fn selector(value: &Value) -> Result<Zeroizing<String>, SdJwtEnvelopeError> {
    value
        .as_str()
        .filter(|text| !text.trim().is_empty() && text.len() <= MAX_SD_JWT_EXPECTED_CLAIM_BYTES)
        .map(|text| Zeroizing::new(text.to_owned()))
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)
}
