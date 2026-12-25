// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::base64url_to_bytes;
use zeroize::Zeroizing;

mod protect_identifier;
mod validate_public_key;

use protect_identifier::{decode_identifier, encode_identifier};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;
use validate_public_key::{
    validate_akp_public_key, validate_ec_public_key, validate_okp_public_key,
    validate_rsa_public_key,
};

const MAX_JWK_BYTES: usize = 1_048_576;
const MAX_JWK_DEPTH: u8 = 32;
const MAX_JWK_NODES: usize = 16_384;
const MAX_ENCODED_JWK_BYTES: usize = 1_398_104;
const DID_JWK_PREFIX: &str = "did:jwk:";
const DID_JWK_FRAGMENT: &str = "#0";
const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1_312;
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;
const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
const MIN_RSA_MODULUS_BITS: usize = 2_048;
const MAX_RSA_MODULUS_BITS: usize = 16_384;
const MAX_RSA_EXPONENT_BYTES: usize = 8;
const BITS_PER_BYTE: usize = 8;
const PRIVATE_JWK_MEMBERS: &[&str] = &[
    "d",
    "p",
    "q",
    "dp",
    "dq",
    "qi",
    "oth",
    "k",
    "priv",
    "privateKey",
    "secretKey",
];

include!("generated/method_models_api.rs");

include!("generated/method_methods_api.rs");

impl DidJwkError {
    const fn new_impl(reason: DidJwkErrorReason) -> Self {
        Self {
            reason,
            upstream: None,
        }
    }
}

impl From<DidJwkErrorReason> for IdentityCoreErrorReason {
    fn from(reason: DidJwkErrorReason) -> Self {
        match reason {
            DidJwkErrorReason::InvalidPrefix => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PREFIX,
            DidJwkErrorReason::EmptyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_EMPTY_IDENTIFIER
            }
            DidJwkErrorReason::InvalidBase64Url => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_BASE64URL
            }
            DidJwkErrorReason::InvalidJson => Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
            DidJwkErrorReason::InvalidPublicJwk => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PUBLIC_JWK
            }
            DidJwkErrorReason::PrivateKeyMaterial => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_PRIVATE_KEY_MATERIAL
            }
            DidJwkErrorReason::SerializationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_JSON_SERIALIZATION_FAILED
            }
        }
    }
}

impl From<DidJwkError> for IdentityCoreErrorReason {
    fn from(error: DidJwkError) -> Self {
        error.reason.into()
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;

include!("generated/method_operations_api.rs");

fn generate_did_jwk_impl(jwk: &LegacyJsonValue) -> Result<String, DidJwkError> {
    validate_public_jwk(jwk)?;
    let json =
        identity_core_primitives::encode_json::encode_guarded_json_with_limit(jwk, MAX_JWK_BYTES)
            .map_err(|_| DidJwkError::new(DidJwkErrorReason::SerializationFailed))?;
    generate_did_jwk_from_json_bytes(&json)
}

fn generate_did_jwk_from_json_bytes_impl(json: &[u8]) -> Result<String, DidJwkError> {
    let _identifier = decode_identifier(json)?;
    encode_identifier(DID_JWK_PREFIX, json)
}

fn did_jwk_url_impl(did: &str) -> Result<String, DidJwkError> {
    parse_did_jwk(did)?;
    protect_identifier::append_fragment(did, DID_JWK_FRAGMENT)
}

fn parse_did_jwk_impl(did: &str) -> Result<DidJwkIdentifier, DidJwkError> {
    let encoded = did
        .strip_prefix(DID_JWK_PREFIX)
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPrefix))?;
    if encoded.is_empty() {
        return Err(DidJwkError::new(DidJwkErrorReason::EmptyIdentifier));
    }
    if !encoded.bytes().all(is_base64url_byte) {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidBase64Url));
    }

    // Bound allocation before decoding an untrusted method-specific identifier.
    if encoded.len() > MAX_ENCODED_JWK_BYTES {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidJson));
    }
    let decoded = Zeroizing::new(base64url_to_bytes(encoded).map_err(|error| {
        DidJwkError::with_upstream(
            DidJwkErrorReason::InvalidBase64Url,
            identity_core_primitives::map_codec_error::base64url(
                error,
                DidJwkErrorReason::InvalidBase64Url.into(),
            ),
        )
    })?);
    decode_identifier(&decoded)
}

fn is_valid_did_jwk_impl(did: &str) -> bool {
    parse_did_jwk(did).is_ok()
}

fn validate_public_jwk_impl(jwk: &LegacyJsonValue) -> Result<(), DidJwkError> {
    if !jwk.is_well_formed(MAX_JWK_DEPTH, MAX_JWK_NODES) {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidJson));
    }
    let object = jwk;
    for member in PRIVATE_JWK_MEMBERS {
        if object.get(member).is_some() {
            return Err(DidJwkError::new(DidJwkErrorReason::PrivateKeyMaterial));
        }
    }

    validate_optional_metadata(object)?;
    let key_type = object
        .get("kty")
        .and_then(LegacyJsonValue::as_str)
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    match key_type {
        "OKP" => {
            require_string_members(object, &["crv", "x"])?;
            validate_okp_public_key(object)?;
        }
        "EC" => {
            require_string_members(object, &["crv", "x", "y"])?;
            validate_ec_public_key(object)?;
        }
        "RSA" => {
            require_string_members(object, &["n", "e"])?;
            validate_rsa_public_key(object)?;
        }
        "AKP" => {
            require_string_members(object, &["alg", "pub"])?;
            validate_akp_public_key(object)?;
        }
        _ => return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk)),
    }
    validate_algorithm_metadata(object, key_type)
}

fn validate_algorithm_metadata(
    object: &LegacyJsonValue,
    key_type: &str,
) -> Result<(), DidJwkError> {
    let algorithm = object.get("alg").and_then(LegacyJsonValue::as_str);
    if algorithm.is_some_and(|value| value == "none" || value.starts_with("HS")) {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
    }
    let curve = object.get("crv").and_then(LegacyJsonValue::as_str);
    let algorithm_matches = match (key_type, curve, algorithm) {
        (_, _, None) => true,
        ("OKP", Some("Ed25519" | "Ed448"), Some("EdDSA")) => true,
        ("OKP", Some("X25519" | "X448"), Some(value)) => value.starts_with("ECDH-ES"),
        ("EC", Some("P-256"), Some("ES256"))
        | ("EC", Some("P-384"), Some("ES384"))
        | ("EC", Some("P-521"), Some("ES512"))
        | ("EC", Some("secp256k1"), Some("ES256K")) => true,
        ("EC", _, Some(value)) if value.starts_with("ECDH-ES") => true,
        ("RSA", _, Some(value)) => {
            value.starts_with("RS") || value.starts_with("PS") || value.starts_with("RSA-OAEP")
        }
        ("AKP", _, Some(value)) => !value.is_empty(),
        _ => false,
    };
    if !algorithm_matches {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
    }
    match object.get("use").and_then(LegacyJsonValue::as_str) {
        Some("sig")
            if matches!(curve, Some("X25519" | "X448"))
                || algorithm.is_some_and(|value| {
                    value.starts_with("ECDH-ES") || value.starts_with("RSA-OAEP")
                }) =>
        {
            Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
        }
        Some("enc")
            if matches!(curve, Some("Ed25519" | "Ed448"))
                || algorithm.is_some_and(|value| {
                    value.starts_with("ES") || value.starts_with("RS") || value.starts_with("PS")
                }) =>
        {
            Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
        }
        _ => Ok(()),
    }
}

fn validate_optional_metadata(object: &LegacyJsonValue) -> Result<(), DidJwkError> {
    let use_value = match object.get("use") {
        Some(value) if value.as_str().is_some_and(|text| !text.is_empty()) => value.as_str(),
        Some(_) => return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk)),
        None => None,
    };
    for name in ["alg", "kid"] {
        if object
            .get(name)
            .is_some_and(|value| value.as_str().is_none_or(str::is_empty))
        {
            return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
        }
    }
    let Some(key_operations) = object.get("key_ops") else {
        return Ok(());
    };
    let operations = key_operations
        .as_array()
        .filter(|operations| !operations.is_empty())
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    let mut seen = std::collections::BTreeSet::new();
    for operation in operations {
        let operation = operation
            .as_str()
            .filter(|operation| !operation.is_empty())
            .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
        if !seen.insert(operation) {
            return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
        }
        // RFC 7517 permits extension values for both `use` and `key_ops`.
        // Apply the registered sig/enc consistency rules when those standard
        // values are used, and preserve forward-compatible extension names.
        if matches!(use_value, Some("sig"))
            && matches!(
                operation,
                "encrypt" | "decrypt" | "wrapKey" | "unwrapKey" | "deriveKey" | "deriveBits"
            )
            || matches!(use_value, Some("enc")) && matches!(operation, "sign" | "verify")
        {
            return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
        }
    }
    Ok(())
}

fn require_string_members(object: &LegacyJsonValue, members: &[&str]) -> Result<(), DidJwkError> {
    for member in members {
        match object.get(member).and_then(LegacyJsonValue::as_str) {
            Some(value) if !value.is_empty() => {}
            _ => return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk)),
        }
    }
    Ok(())
}

fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

impl DidJwkError {
    pub(crate) fn with_upstream(
        reason: DidJwkErrorReason,
        upstream: reallyme_ssi_proto::upstream_failure::UpstreamFailure,
    ) -> Self {
        Self {
            reason,
            upstream: Some(upstream),
        }
    }
    pub(crate) fn from_component(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        reason: DidJwkErrorReason,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::with_upstream(reason, failure.with_context(reason.into())),
            None => Self::new(reason),
        }
    }
}
impl reallyme_ssi_proto::upstream_failure::StackErrorSource for DidJwkError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        self.upstream
    }
}
impl From<DidJwkError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: DidJwkError) -> Self {
        match error.upstream {
            Some(failure) => failure.into(),
            None => IdentityCoreErrorReason::from(error).into(),
        }
    }
}
