// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    DidJwkError, DidJwkErrorReason, BITS_PER_BYTE, MAX_RSA_EXPONENT_BYTES, MAX_RSA_MODULUS_BITS,
    MIN_RSA_MODULUS_BITS, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_87_PUBLIC_KEY_LEN,
};

fn decode_base64url_member(
    object: &serde_json::Map<String, Value>,
    member: &str,
) -> Result<Zeroizing<Vec<u8>>, DidJwkError> {
    let encoded = object
        .get(member)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    let decoded = Zeroizing::new(
        base64url_to_bytes(encoded)
            .map_err(|_| DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?,
    );
    let canonical = Zeroizing::new(bytes_to_base64url(&decoded));
    if decoded.is_empty() || canonical.as_str() != encoded {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
    }
    Ok(decoded)
}

pub(super) fn validate_okp_public_key(
    object: &serde_json::Map<String, Value>,
) -> Result<(), DidJwkError> {
    use reallyme_crypto::operations::key_encoding::{
        encode_ed25519_public_key, encode_x25519_public_key,
    };

    let public_key = decode_base64url_member(object, "x")?;
    let valid = match object.get("crv").and_then(Value::as_str) {
        Some("Ed25519") => {
            encode_ed25519_public_key(&public_key)
                .map(Zeroizing::new)
                .is_ok()
                && validate_ed25519_point(&public_key)
        }
        Some("X25519") => encode_x25519_public_key(&public_key)
            .map(Zeroizing::new)
            .is_ok(),
        // Ed448 and X448 are registered OKP curves. The shared crypto backend
        // does not operate on them, so this boundary enforces their normative
        // fixed-width encodings without claiming algorithm support.
        Some("Ed448") => public_key.len() == 57,
        Some("X448") => public_key.len() == 56,
        _ => false,
    };
    valid
        .then_some(())
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
}

fn validate_ed25519_point(public_key: &[u8]) -> bool {
    let Ok(encoded) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let encoded = Zeroizing::new(encoded);
    let compressed = Zeroizing::new(curve25519_dalek::edwards::CompressedEdwardsY(*encoded));
    compressed.decompress().is_some_and(|point| {
        let point = Zeroizing::new(point);
        let round_trip = Zeroizing::new(point.compress());
        round_trip.as_bytes() == &*encoded && !point.is_small_order()
    })
}

pub(super) fn validate_ec_public_key(
    object: &serde_json::Map<String, Value>,
) -> Result<(), DidJwkError> {
    use reallyme_crypto::operations::key_encoding::{
        decompress_p256_public_key, decompress_p384_public_key, decompress_p521_public_key,
        decompress_secp256k1_public_key,
    };

    let x = decode_base64url_member(object, "x")?;
    let y = decode_base64url_member(object, "y")?;
    let expected_coordinate_len = match object.get("crv").and_then(Value::as_str) {
        Some("P-256" | "secp256k1") => 32,
        Some("P-384") => 48,
        Some("P-521") => 66,
        _ => {
            return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
        }
    };
    if x.len() != expected_coordinate_len || y.len() != expected_coordinate_len {
        return Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk));
    }
    let last_y = y
        .last()
        .copied()
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    let capacity = expected_coordinate_len
        .checked_add(1)
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    let mut compressed = Zeroizing::new(Vec::new());
    compressed
        .try_reserve_exact(capacity)
        .map_err(|_| DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    compressed.push(if last_y & 1 == 0 { 0x02 } else { 0x03 });
    compressed.extend_from_slice(&x);

    let valid = match object.get("crv").and_then(Value::as_str) {
        Some("P-256") => decompress_p256_public_key(&compressed).is_ok_and(|point| {
            let point = Zeroizing::new(point);
            point.get(1..33) == Some(x.as_slice()) && point.get(33..65) == Some(y.as_slice())
        }),
        Some("P-384") => decompress_p384_public_key(&compressed).is_ok_and(|point| {
            let point = Zeroizing::new(point);
            point.get(1..49) == Some(x.as_slice()) && point.get(49..97) == Some(y.as_slice())
        }),
        Some("P-521") => decompress_p521_public_key(&compressed).is_ok_and(|point| {
            let point = Zeroizing::new(point);
            point.get(1..67) == Some(x.as_slice()) && point.get(67..133) == Some(y.as_slice())
        }),
        Some("secp256k1") => {
            decompress_secp256k1_public_key(&compressed).is_ok_and(|(validated_x, validated_y)| {
                let validated_x = Zeroizing::new(validated_x);
                let validated_y = Zeroizing::new(validated_y);
                validated_x.as_slice() == x.as_slice() && validated_y.as_slice() == y.as_slice()
            })
        }
        _ => false,
    };
    valid
        .then_some(())
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
}

pub(super) fn validate_rsa_public_key(
    object: &serde_json::Map<String, Value>,
) -> Result<(), DidJwkError> {
    let modulus = decode_base64url_member(object, "n")?;
    let exponent = decode_base64url_member(object, "e")?;
    let canonical_uint = |value: &[u8]| {
        !value.is_empty() && value.first() != Some(&0) && value.iter().any(|byte| *byte != 0)
    };
    let exponent_is_valid = canonical_uint(&exponent)
        && exponent.len() <= MAX_RSA_EXPONENT_BYTES
        && exponent.last().is_some_and(|byte| byte & 1 == 1)
        && !(exponent.len() == 1 && exponent.first().is_some_and(|value| *value < 3));
    let modulus_bits = unsigned_integer_bits(&modulus)?;
    let modulus_is_odd = modulus.last().is_some_and(|byte| byte & 1 == 1);
    if canonical_uint(&modulus)
        && modulus_is_odd
        && (MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&modulus_bits)
        && exponent_is_valid
    {
        Ok(())
    } else {
        Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
    }
}

fn unsigned_integer_bits(value: &[u8]) -> Result<usize, DidJwkError> {
    let first = value
        .first()
        .copied()
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    let leading_zero_bits = usize::try_from(first.leading_zeros())
        .map_err(|_| DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;
    value
        .len()
        .checked_mul(BITS_PER_BYTE)
        .and_then(|bits| bits.checked_sub(leading_zero_bits))
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
}

pub(super) fn validate_akp_public_key(
    object: &serde_json::Map<String, Value>,
) -> Result<(), DidJwkError> {
    let public_key = decode_base64url_member(object, "pub")?;
    let algorithm = object
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))?;

    // RFC 9964 fixes the public-key size for each registered ML-DSA algorithm.
    // AKP is deliberately extensible, so structurally valid keys for other
    // algorithms remain resolvable rather than being rejected as unknown.
    let expected_len = match algorithm {
        "ML-DSA-44" => Some(ML_DSA_44_PUBLIC_KEY_LEN),
        "ML-DSA-65" => Some(ML_DSA_65_PUBLIC_KEY_LEN),
        "ML-DSA-87" => Some(ML_DSA_87_PUBLIC_KEY_LEN),
        _ => None,
    };
    if expected_len.is_none_or(|expected_len| public_key.len() == expected_len) {
        Ok(())
    } else {
        Err(DidJwkError::new(DidJwkErrorReason::InvalidPublicJwk))
    }
}
