// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::dispatch::hash_digest;
use reallyme_crypto::jwk::Jwk;
use reallyme_crypto::operations::constant_time::equal as constant_time_equal;
use reallyme_jose::jwt::{
    decode_verify_jwt_with_claims_validation_and_header_validation,
    encode_signed_jwt_with_header_options, encode_signed_jwt_with_signer_and_header_options,
    JwtClaimsValidationPolicy, JwtError, JwtHeaderEncodeOptions, JwtHeaderValidationOptions,
    JwtTemporalValidationPolicy,
};
use reallyme_jose::Signer;
use reallyme_ssi_proto::generated::legacy_credential::SdJwtKeyBindingClaims;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::Zeroizing;

use crate::sensitive::JsonOwner;
use crate::signing_jwk::{public_key_bytes, read_confirmation_key};
use crate::{serialize_sd_jwt_compact, SdJwtEnvelopeError, SdJwtHashAlgorithm};

const KEY_BINDING_TYP: &str = "kb+jwt";
const KEY_BINDING_TYP_VALUES: &[&str] = &[KEY_BINDING_TYP];
const SD_HASH_CLAIM_NAME: &str = "sd_hash";
const NONCE_CLAIM_NAME: &str = "nonce";
// A verifier may choose a shorter freshness window, but never a bearer-like
// multi-day lifetime through accidental policy configuration.
include!("generated/holder_binding_symbols_api.rs");
pub(crate) const MAX_ISSUER_PAYLOAD_BYTES: usize = 262_144;

#[cfg(kani)]
mod proof_tests;

#[cfg(test)]
#[path = "holder_binding_akp_tests.rs"]
mod akp_tests;

include!("generated/holder_binding_result_api.rs");

impl core::fmt::Debug for KeyBindingVerificationOptions<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyBindingVerificationOptions([REDACTED])")
    }
}

include!("generated/holder_binding_methods_api.rs");

impl KeyBindingVerificationOptions<'_> {
    fn validate_impl(&self) -> Result<(), SdJwtEnvelopeError> {
        if self.expected_audience.is_empty()
            || self.expected_nonce.is_empty()
            || self.now_unix == 0
            || self.max_future_iat_skew_seconds > MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS
            || self.max_iat_age_seconds == 0
            || self.max_iat_age_seconds > MAX_KB_JWT_AGE_SECONDS
        {
            return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
        }
        Ok(())
    }
}

impl core::fmt::Debug for KeyBindingJwtBuildOptions<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyBindingJwtBuildOptions([REDACTED])")
    }
}

impl core::fmt::Debug for KeyBindingJwtSignerOptions<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyBindingJwtSignerOptions([REDACTED])")
    }
}

include!("generated/holder_binding_operations_api.rs");

fn build_key_binding_jwt_impl(
    issuer_signed_jwt: &str,
    disclosures: &[String],
    options: &KeyBindingJwtBuildOptions<'_>,
) -> Result<String, SdJwtEnvelopeError> {
    build_with_signing(
        issuer_signed_jwt,
        disclosures,
        options.audience,
        options.nonce,
        options.issued_at_unix,
        |claims, header| {
            encode_signed_jwt_with_header_options(
                claims,
                options.holder_jwk,
                options.holder_private_key,
                header,
            )
        },
    )
}

fn build_key_binding_jwt_with_signer_impl(
    issuer_signed_jwt: &str,
    disclosures: &[String],
    options: &KeyBindingJwtSignerOptions<'_>,
) -> Result<String, SdJwtEnvelopeError> {
    build_with_signing(
        issuer_signed_jwt,
        disclosures,
        options.audience,
        options.nonce,
        options.issued_at_unix,
        |claims, header| {
            encode_signed_jwt_with_signer_and_header_options(
                claims,
                options.holder_jwk,
                options.holder_signer,
                header,
            )
        },
    )
}

fn build_with_signing(
    issuer_signed_jwt: &str,
    disclosures: &[String],
    audience: &str,
    nonce: &str,
    issued_at_unix: u64,
    sign: impl FnOnce(&SdJwtKeyBindingClaims, &JwtHeaderEncodeOptions) -> Result<String, JwtError>,
) -> Result<String, SdJwtEnvelopeError> {
    if audience.is_empty() || nonce.is_empty() || issued_at_unix == 0 {
        return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
    }

    let compact_without_kb =
        Zeroizing::new(serialize_sd_jwt_compact(issuer_signed_jwt, disclosures)?);
    let hash_algorithm = hash_algorithm_from_issuer_jwt(issuer_signed_jwt)?;
    let sd_hash = bytes_to_base64url(&hash_digest(
        hash_algorithm.dispatch_algorithm(),
        compact_without_kb.as_bytes(),
    )?);

    let claims = SdJwtKeyBindingClaims {
        sd_hash: sd_hash.into(),
        aud: audience.to_owned().into(),
        nonce: nonce.to_owned().into(),
        iat: issued_at_unix,
    };
    // Both signing paths consume the same generated claim order. A map
    // would let dependency feature unification change the signing bytes.
    sign(
        &claims,
        &JwtHeaderEncodeOptions::new(Some(KEY_BINDING_TYP.to_owned())),
    )
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            (SdJwtEnvelopeError::InvalidKeyBindingJwt).into(),
        ))
    })
}

pub(crate) fn verify_key_binding_jwt(
    issuer_signed_jwt: &str,
    disclosures: &[String],
    key_binding_jwt: &str,
    options: &KeyBindingVerificationOptions<'_>,
    hash_algorithm: SdJwtHashAlgorithm,
) -> Result<LegacyJsonValue, SdJwtEnvelopeError> {
    options.validate()?;
    let temporal_policy = JwtTemporalValidationPolicy::new(
        false,
        false,
        true,
        0,
        options.max_future_iat_skew_seconds,
    );
    let claims_policy =
        JwtClaimsValidationPolicy::new(temporal_policy, options.expected_audience, None, None);
    let mut payload: JsonOwner = decode_verify_jwt_with_claims_validation_and_header_validation(
        key_binding_jwt,
        options.holder_jwk,
        options.holder_public_key,
        options.now_unix,
        claims_policy,
        &JwtHeaderValidationOptions::new(false, false, KEY_BINDING_TYP_VALUES),
    )
    .map(JsonOwner::from_generated)
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            SdJwtEnvelopeError::InvalidKeyBindingJwt.into(),
        ))
    })?;

    let issued_at = payload
        .get("iat")
        .and_then(LegacyJsonValue::as_u64)
        .ok_or(SdJwtEnvelopeError::InvalidKeyBindingJwt)?;
    validate_binding_age(issued_at, options.now_unix, options.max_iat_age_seconds)?;

    let compact_without_kb =
        Zeroizing::new(serialize_sd_jwt_compact(issuer_signed_jwt, disclosures)?);
    let expected_sd_hash = Zeroizing::new(bytes_to_base64url(&hash_digest(
        hash_algorithm.dispatch_algorithm(),
        compact_without_kb.as_bytes(),
    )?));

    let object = payload
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidKeyBindingJwt)?;
    validate_binding_context(
        object
            .get(SD_HASH_CLAIM_NAME)
            .and_then(LegacyJsonValue::as_str)
            .map(str::as_bytes),
        object
            .get(NONCE_CLAIM_NAME)
            .and_then(LegacyJsonValue::as_str)
            .map(str::as_bytes),
        expected_sd_hash.as_bytes(),
        options.expected_nonce.as_bytes(),
    )?;

    Ok(payload.take())
}

fn validate_binding_age(issued_at: u64, now: u64, max_age: u64) -> Result<(), SdJwtEnvelopeError> {
    let stale_after = issued_at
        .checked_add(max_age)
        .ok_or(SdJwtEnvelopeError::InvalidKeyBindingJwt)?;
    if stale_after < now {
        return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
    }
    Ok(())
}

fn validate_binding_context(
    sd_hash: Option<&[u8]>,
    nonce: Option<&[u8]>,
    expected_sd_hash: &[u8],
    expected_nonce: &[u8],
) -> Result<(), SdJwtEnvelopeError> {
    if !sd_hash.is_some_and(|value| constant_time_equal(value, expected_sd_hash))
        || !nonce.is_some_and(|value| constant_time_equal(value, expected_nonce))
    {
        return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
    }
    Ok(())
}

pub(crate) fn hash_algorithm_from_payload(
    issuer_payload: &LegacyJsonValue,
) -> Result<SdJwtHashAlgorithm, SdJwtEnvelopeError> {
    match issuer_payload.get("_sd_alg") {
        Some(value) => SdJwtHashAlgorithm::parse(
            value
                .as_str()
                .ok_or(SdJwtEnvelopeError::InvalidHashAlgorithmClaim)?,
        ),
        None => Ok(SdJwtHashAlgorithm::default_for_sd_jwt()),
    }
}

fn hash_algorithm_from_issuer_jwt(
    issuer_signed_jwt: &str,
) -> Result<SdJwtHashAlgorithm, SdJwtEnvelopeError> {
    let parts = crate::frame_compact_jwt::frame_compact_jwt(
        issuer_signed_jwt,
        reallyme_jose::api::contract::JoseJwsTransportCharacterPolicy::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_OPAQUE_UTF8,
        SdJwtEnvelopeError::InvalidIssuerJwt,
    )?;
    let payload = parts.payload();
    if payload.len() > MAX_ISSUER_PAYLOAD_BYTES {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let payload = Zeroizing::new(base64url_to_bytes(payload).map_err(|error| {
        SdJwtEnvelopeError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtEnvelopeError::InvalidIssuerJwt).into(),
        ))
    })?);
    if payload.len() > MAX_ISSUER_PAYLOAD_BYTES {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let value = JsonOwner::parse(&payload).map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?;
    hash_algorithm_from_payload(&value)
}

pub(crate) fn validate_key_binding_confirmation(
    issuer_payload: &LegacyJsonValue,
    options: &KeyBindingVerificationOptions<'_>,
) -> Result<(), SdJwtEnvelopeError> {
    let confirmation_jwk = issuer_payload
        .get("cnf")
        .and_then(LegacyJsonValue::as_object)
        .and_then(|confirmation| confirmation.get("jwk"))
        .ok_or(SdJwtEnvelopeError::InvalidKeyBindingJwt)?;
    let confirmation_jwk =
        read_confirmation_key(confirmation_jwk, SdJwtEnvelopeError::InvalidKeyBindingJwt)?;
    let confirmation_public_key = public_key_bytes(
        confirmation_jwk.as_jwk(),
        SdJwtEnvelopeError::InvalidKeyBindingJwt,
    )?;
    if let (Jwk::Akp(confirmation), Jwk::Akp(supplied)) =
        (confirmation_jwk.as_jwk(), options.holder_jwk)
    {
        // RFC 9964 §6 defines the AKP identity by these three public members.
        // Compare them directly and bind the raw bytes consumed by the verifier.
        if confirmation.kty != supplied.kty
            || confirmation.alg != supplied.alg
            || !constant_time_equal(
                confirmation.public_key.as_bytes(),
                supplied.public_key.as_bytes(),
            )
            || !constant_time_equal(&confirmation_public_key, options.holder_public_key)
        {
            return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
        }
        return Ok(());
    }
    // RFC 9901 §§4.1.2 and 7.3 bind KB-JWT verification to the key fixed by
    // the issuer-signed `cnf` claim. The thumbprint binds the supplied JWK to
    // the confirmation JWK; the raw comparison then binds the caller's actual
    // verification bytes to that authenticated confirmation key.
    let confirmation_thumbprint = jwk_thumbprint_sha256(confirmation_jwk.as_jwk())?;
    let supplied_thumbprint = jwk_thumbprint_sha256(options.holder_jwk)?;
    validate_confirmation_material(
        &confirmation_thumbprint,
        &supplied_thumbprint,
        confirmation_public_key.as_slice(),
        options.holder_public_key,
    )
}

fn validate_confirmation_material(
    confirmation_thumbprint: &[u8; 32],
    supplied_thumbprint: &[u8; 32],
    confirmation_public_key: &[u8],
    supplied_public_key: &[u8],
) -> Result<(), SdJwtEnvelopeError> {
    if !constant_time_equal(confirmation_thumbprint, supplied_thumbprint)
        || !constant_time_equal(confirmation_public_key, supplied_public_key)
    {
        return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
    }

    Ok(())
}

fn jwk_thumbprint_sha256(jwk: &Jwk) -> Result<Zeroizing<[u8; 32]>, SdJwtEnvelopeError> {
    let invalid = SdJwtEnvelopeError::InvalidKeyBindingJwt;
    let (kty, crv, x, y) = match jwk {
        Jwk::Ec(ec) => (
            ec.kty.as_str(),
            ec.crv.as_str(),
            ec.x.as_str(),
            Some(ec.y.as_str()),
        ),
        Jwk::Okp(okp) => (okp.kty.as_str(), okp.crv.as_str(), okp.x.as_str(), None),
        _ => return Err(invalid),
    };
    let y = match kty {
        "EC" => Some(y.filter(|value| !value.is_empty()).ok_or(invalid)?),
        "OKP" => None,
        _ => return Err(invalid),
    };
    if crv.is_empty() || x.is_empty() {
        return Err(invalid);
    }
    let members = match (kty, y) {
        ("EC", Some(y)) => reallyme_jose::jwk::JwkThumbprintMembers::Ec { crv, x, y },
        ("OKP", None) => reallyme_jose::jwk::JwkThumbprintMembers::Okp { crv, x },
        _ => return Err(invalid),
    };
    reallyme_jose::jwk::thumbprint_sha256(&members).map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            invalid.into(),
        ))
    })
}
