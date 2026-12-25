// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_ssi_proto::generated::legacy_credential::LegacyJwtVcPayload;
use reallyme_ssi_proto::GuardedBytes;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::JwtVcEnvelopeError;

const MAX_CREDENTIAL_CBOR_BYTES: usize = 1024 * 1024;
const MAX_CREDENTIAL_PROTO_BYTES: usize = 1024 * 1024;

fn maximum_base64url_len(decoded_limit: usize) -> Result<usize, JwtVcEnvelopeError> {
    decoded_limit
        .checked_add(2)
        .and_then(|value| value.checked_div(3))
        .and_then(|value| value.checked_mul(4))
        .ok_or(JwtVcEnvelopeError::ResourceLimit)
}

include!("generated/claims_result_api.rs");

impl From<&JwtVcPayload> for LegacyJwtVcPayload {
    fn from(value: &JwtVcPayload) -> Self {
        LegacyJwtVcPayload {
            iss: value.iss.clone().into(),
            sub: value.sub.clone().into(),
            nbf: value.nbf,
            exp: value.exp,
            iat: value.iat,
            jti: value.jti.clone().map(Into::into),
            vc_cbor: value.credential_cbor.clone().into(),
            vc_proto: value.credential_proto.clone().map(Into::into),
        }
    }
}

impl From<LegacyJwtVcPayload> for JwtVcPayload {
    fn from(payload: LegacyJwtVcPayload) -> Self {
        Self {
            iss: payload.iss.as_ref().to_owned(),
            sub: payload.sub.as_ref().to_owned(),
            nbf: payload.nbf,
            exp: payload.exp,
            iat: payload.iat,
            jti: payload.jti.as_deref().map(str::to_owned),
            credential_cbor: payload.vc_cbor.as_ref().to_owned(),
            credential_proto: payload.vc_proto.as_deref().map(str::to_owned),
        }
    }
}

impl core::fmt::Debug for JwtVcPayload {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("JwtVcPayload")
            .field("iss", &"<redacted>")
            .field("sub", &"<redacted>")
            .field("nbf", &self.nbf)
            .field("exp", &self.exp)
            .field("iat", &self.iat)
            .field("jti", &"<redacted>")
            .field("credential_cbor", &"<redacted>")
            .field("credential_proto", &"<redacted>")
            .finish()
    }
}

include!("generated/claims_operations_api.rs");

fn validate_jwt_vc_claims_impl(payload: &JwtVcPayload) -> Result<(), JwtVcEnvelopeError> {
    decode_validated_credential_bytes(payload).map(|_| ())
}

/// Decoded credential bytes carried by a structurally valid JWT-VC payload.
pub(crate) struct DecodedJwtVcCredential {
    pub(crate) credential_cbor: GuardedBytes,
    pub(crate) credential_proto: Option<GuardedBytes>,
}

/// Validate JWT-VC claim structure and return the decoded credential bytes so
/// verification does not decode the base64url payload twice.
pub(crate) fn decode_validated_credential_bytes(
    payload: &JwtVcPayload,
) -> Result<DecodedJwtVcCredential, JwtVcEnvelopeError> {
    if payload.iss.is_empty() || payload.sub.is_empty() || payload.credential_cbor.is_empty() {
        return Err(JwtVcEnvelopeError::InvalidPayload);
    }

    let not_before = numeric_date(payload.nbf)?;
    let expires = numeric_date(payload.exp)?;
    numeric_date(payload.iat)?;

    if let (Some(not_before), Some(expires)) = (not_before, expires) {
        if expires <= not_before {
            return Err(JwtVcEnvelopeError::InvalidPayload);
        }
    }

    if payload.credential_cbor.len() > maximum_base64url_len(MAX_CREDENTIAL_CBOR_BYTES)? {
        return Err(JwtVcEnvelopeError::ResourceLimit);
    }
    // Keep the decoded bytes protected while checking CBOR, the optional
    // protobuf claim, and the verification clock.
    let credential_cbor = GuardedBytes::from(base64url_to_bytes(&payload.credential_cbor)?);
    if credential_cbor.is_empty() {
        return Err(JwtVcEnvelopeError::InvalidPayload);
    }
    reallyme_codec::cbor::decode_dag_cbor(&credential_cbor)
        .map_err(|_| JwtVcEnvelopeError::InvalidCredentialCbor)?;

    let credential_proto = match &payload.credential_proto {
        Some(proto) => {
            if proto.len() > maximum_base64url_len(MAX_CREDENTIAL_PROTO_BYTES)? {
                return Err(JwtVcEnvelopeError::ResourceLimit);
            }
            let proto_bytes = GuardedBytes::from(base64url_to_bytes(proto)?);
            if proto_bytes.is_empty() {
                return Err(JwtVcEnvelopeError::InvalidPayload);
            }
            Some(proto_bytes)
        }
        None => None,
    };

    Ok(DecodedJwtVcCredential {
        credential_cbor,
        credential_proto,
    })
}

/// Convert an optional JWT NumericDate claim into non-negative Unix seconds.
pub(crate) fn numeric_date(value: Option<i64>) -> Result<Option<u64>, JwtVcEnvelopeError> {
    value
        .map(|seconds| u64::try_from(seconds).map_err(|_| JwtVcEnvelopeError::InvalidTemporalClaim))
        .transpose()
}
