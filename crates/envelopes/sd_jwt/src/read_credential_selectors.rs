// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_jose::api::contract::JoseJwsTransportCharacterPolicy;
use reallyme_jose::jwt::MAX_COMPACT_JWT_BYTES;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::frame_compact_jwt::frame_compact_jwt;
use crate::sensitive::JsonOwner;
use crate::{parse_sd_jwt_compact, SdJwtEnvelopeError, MAX_SD_JWT_EXPECTED_CLAIM_BYTES};

include!("generated/read_credential_selectors_models_api.rs");

include!("generated/read_credential_selectors_methods_api.rs");

impl UnverifiedSdJwtCredentialSelectors {
    fn issuer_impl(&self) -> &str {
        self.issuer.as_str()
    }

    fn key_id_impl(&self) -> Option<&str> {
        self.key_id.as_ref().map(|key_id| key_id.as_str())
    }

    fn credential_type_impl(&self) -> &str {
        self.credential_type.as_str()
    }

    fn status_impl(&self) -> Option<&LegacyJsonValue> {
        self.status.as_deref()
    }
}

impl fmt::Debug for UnverifiedSdJwtCredentialSelectors {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UnverifiedSdJwtCredentialSelectors([REDACTED])")
    }
}

include!("generated/read_credential_selectors_operations_api.rs");

fn read_unverified_sd_jwt_credential_selectors_impl(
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
        .as_object_mut()
        .and_then(|object| object.get_mut("status"))
        .map(|value| {
            if !value.is_object() {
                return Err(context);
            }
            Ok(JsonOwner::new(core::mem::take(value)))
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
    let value = JsonOwner::decode(&json, None).map_err(|reason| {
        SdJwtEnvelopeError::Upstream(UpstreamFailure::codec(reason, context.into()))
    })?;
    if !value.is_object() {
        return Err(context);
    }
    Ok(value)
}

fn selector(value: &LegacyJsonValue) -> Result<Zeroizing<String>, SdJwtEnvelopeError> {
    value
        .as_str()
        .filter(|text| !text.trim().is_empty() && text.len() <= MAX_SD_JWT_EXPECTED_CLAIM_BYTES)
        .map(|text| Zeroizing::new(text.to_owned()))
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)
}
