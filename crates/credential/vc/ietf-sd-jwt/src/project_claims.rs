// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::guard_json::JsonValueOwner;
use buffa_types::sensitive::Value as KeyMember;
use envelopes_jwk::Jwk;
use reallyme_ssi_proto::generated::legacy_credential::SdJwtConfirmation;
use reallyme_ssi_proto::generated::proto::identity::credential::v1::PublicJwkAdmission;

use crate::IetfSdJwtVcError;

pub(crate) fn confirmation_projection(jwk: &Jwk) -> Result<SdJwtConfirmation, IetfSdJwtVcError> {
    // Preserve the caller's public metadata. No private or symmetric key
    // variant can cross the confirmation boundary.
    let (mut wire, algorithm, usage, id) = match jwk {
        Jwk::Ec(key) => (
            PublicJwkAdmission::default()
                .with_kty(KeyMember::from(key.kty.as_str()))
                .with_crv(KeyMember::from(key.crv.as_str()))
                .with_x(KeyMember::from(key.x.as_str()))
                .with_y(KeyMember::from(key.y.as_str())),
            key.alg.as_deref(),
            key.use_.as_deref(),
            key.kid.as_deref(),
        ),
        Jwk::Okp(key) => (
            PublicJwkAdmission::default()
                .with_kty(KeyMember::from(key.kty.as_str()))
                .with_crv(KeyMember::from(key.crv.as_str()))
                .with_x(KeyMember::from(key.x.as_str())),
            key.alg.as_deref(),
            key.use_.as_deref(),
            key.kid.as_deref(),
        ),
        Jwk::Akp(key) => (
            PublicJwkAdmission::default()
                .with_kty(KeyMember::from(key.kty.as_str()))
                .with_pub(KeyMember::from(key.public_key.as_str())),
            Some(key.alg.as_str()),
            key.use_.as_deref(),
            key.kid.as_deref(),
        ),
    };
    if let Some(value) = algorithm {
        wire.alg = KeyMember::from(value).into();
    }
    if let Some(value) = usage {
        wire.r#use = KeyMember::from(value).into();
    }
    if let Some(value) = id {
        wire.kid = KeyMember::from(value).into();
    }
    let encoded = identity_core_primitives::encode_json::encode_guarded_json_with_limit(
        &wire,
        crate::sensitive::MAX_COMPACT_SD_JWT_BYTES,
    )
    .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let value = decode_projection(&encoded)?;
    let bytes = identity_core_primitives::encode_json::encode_guarded_json(&*value)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    Ok(SdJwtConfirmation { jwk: bytes })
}

// Only top-level objects declare the algorithm. The descriptor owns both
// reserved names and the distinction between a missing and a present claim.
pub(crate) fn digest_claims(
    digests: &mut Vec<String>,
    algorithm: Option<&str>,
) -> Result<JsonValueOwner, IetfSdJwtVcError> {
    use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtDigestClaims;

    if digests.is_empty() {
        return Err(IetfSdJwtVcError::InvalidInput);
    }
    let claims = SdJwtDigestClaims {
        digests: digests.drain(..).map(Into::into).collect(),
        algorithm: algorithm.map(Into::into),
    };
    let encoded = identity_core_primitives::encode_json::encode_guarded_json_with_limit(
        &claims,
        crate::sensitive::MAX_COMPACT_SD_JWT_BYTES,
    )
    .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    decode_projection(&encoded)
}

// Keep the encoded document and every decoded node guarded until we can
// transfer the complete projection to the compatibility owner.
pub(crate) fn decode_projection(
    encoded: &reallyme_ssi_proto::GuardedBytes,
) -> Result<JsonValueOwner, IetfSdJwtVcError> {
    let value = identity_core_primitives::validate_json::decode_guarded_json(encoded.as_slice())
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    Ok(JsonValueOwner::new(value))
}
