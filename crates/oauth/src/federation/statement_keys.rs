// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use der::{asn1::UintRef, Encode, Sequence};
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::ed25519::verify_ed25519;
use reallyme_crypto::rsa::{
    verify_rsa_pkcs1v15, verify_rsa_pss, RsaHash, RsaPssParams, RsaPublicKeyDerEncoding,
    RSA_MAX_MODULUS_BITS,
};
use reallyme_jose::api::contract::JoseExternalJwsAlgorithm as Algorithm;
use reallyme_jose::jws::suites::es256::verify_p256_jose_prehash;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue as Value;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    EntityConfigurationHeader, FederationSigningJwk, FederationSigningJwkSet,
};
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use zeroize::Zeroizing;

use super::validate_trust_chain::{invalid, verification_failed};
use crate::{validation::validate_token, OauthError, OauthResult, Reason};

const MAX_SIGNING_KEYS: usize = 16;
const MAX_RSA_MODULUS_BYTES: usize = RSA_MAX_MODULUS_BITS / 8;
const MAX_RSA_EXPONENT_BYTES: usize = 8;
const P256_COORDINATE_BYTES: usize = 32;
const ED25519_KEY_BYTES: usize = 32;
const P256_SEC1_BYTES: usize = 65;
const SEC1_UNCOMPRESSED: u8 = 4;

include!("generated/signing_key_der_api.rs");

pub(super) fn validate_key_set(set: &FederationSigningJwkSet, wire: &Value) -> OauthResult<()> {
    let keys = wire
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if set.keys.is_empty() || set.keys.len() > MAX_SIGNING_KEYS || set.keys.len() != keys.len() {
        return Err(invalid());
    }
    let mut ids = BTreeSet::new();
    for (key, wire) in set.keys.iter().zip(keys) {
        let object = wire.as_object().ok_or_else(invalid)?;
        if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
            .iter()
            .any(|member| object.contains_key(member))
        {
            return Err(invalid());
        }
        if object.contains_key("keyOps")
            || object
                .get("kty")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || ["alg", "use", "n", "e", "crv", "x", "y"]
                .iter()
                .any(|member| {
                    object
                        .get(member)
                        .is_some_and(|value| value.as_str().is_none_or(str::is_empty))
                })
        {
            return Err(invalid());
        }
        if let Some(operations) = object.get("key_ops") {
            let operations = operations.as_array().ok_or_else(invalid)?;
            if operations.is_empty()
                || operations.len() > MAX_SIGNING_KEYS
                || operations
                    .iter()
                    .any(|operation| operation.as_str().is_none_or(str::is_empty))
            {
                return Err(invalid());
            }
        }
        let kid: &str = key.kid.as_ref();
        validate_token(kid).map_err(|_| invalid())?;
        if !ids.insert(kid) {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn verify_signature(
    algorithm: Algorithm,
    header: &EntityConfigurationHeader,
    issuer_keys: &FederationSigningJwkSet,
    additional_authority: Option<&FederationSigningJwkSet>,
    signing_input: &[u8],
    signature: &[u8],
) -> OauthResult<()> {
    let selected = select_key(issuer_keys, header)?;
    if let Some(authority) = additional_authority {
        let authorized = select_key(authority, header)?;
        if !same_key(selected, authorized) {
            return Err(verification_failed());
        }
    }
    match algorithm {
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_ES256 => {
            require_type(selected, "EC", Some("P-256"))?;
            verify_p256(selected, signing_input, signature)
        }
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_EDDSA => {
            require_type(selected, "OKP", Some("Ed25519"))?;
            let key = component(selected.x.as_deref(), ED25519_KEY_BYTES)?;
            if key.len() != ED25519_KEY_BYTES {
                return Err(verification_failed());
            }
            verify_ed25519(&key, signing_input, signature).map_err(|_| verification_failed())
        }
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_RS256 => {
            verify_rsa(selected, RsaHash::Sha256, None, signing_input, signature)
        }
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_RS384 => {
            verify_rsa(selected, RsaHash::Sha384, None, signing_input, signature)
        }
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_RS512 => {
            verify_rsa(selected, RsaHash::Sha512, None, signing_input, signature)
        }
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_PS256 => verify_rsa(
            selected,
            RsaHash::Sha256,
            Some(32),
            signing_input,
            signature,
        ),
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_PS384 => verify_rsa(
            selected,
            RsaHash::Sha384,
            Some(48),
            signing_input,
            signature,
        ),
        Algorithm::JOSE_EXTERNAL_JWS_ALGORITHM_PS512 => verify_rsa(
            selected,
            RsaHash::Sha512,
            Some(64),
            signing_input,
            signature,
        ),
        _ => Err(verification_failed()),
    }
}

fn require_type(key: &FederationSigningJwk, kty: &str, crv: Option<&str>) -> OauthResult<()> {
    if key.kty.as_ref() == kty && key.crv.as_deref() == crv {
        Ok(())
    } else {
        Err(verification_failed())
    }
}

fn select_key<'a>(
    keys: &'a FederationSigningJwkSet,
    header: &EntityConfigurationHeader,
) -> OauthResult<&'a FederationSigningJwk> {
    let selected = keys
        .keys
        .iter()
        .find(|key| key.kid == header.kid)
        .ok_or_else(verification_failed)?;
    if selected
        .alg
        .as_deref()
        .is_some_and(|alg| alg != header.alg.as_ref())
        || selected
            .r#use
            .as_deref()
            .is_some_and(|usage| usage != "sig")
        || (!selected.key_ops.is_empty()
            && !selected.key_ops.iter().any(|op| op.as_ref() == "verify"))
    {
        return Err(verification_failed());
    }
    Ok(selected)
}

pub(super) fn same_key(left: &FederationSigningJwk, right: &FederationSigningJwk) -> bool {
    left.kty == right.kty
        && left.crv == right.crv
        && left.n == right.n
        && left.e == right.e
        && left.x == right.x
        && left.y == right.y
}

fn component(value: Option<&str>, max_decoded_bytes: usize) -> OauthResult<Zeroizing<Vec<u8>>> {
    let encoded = value.ok_or_else(verification_failed)?;
    let max_encoded_bytes = max_decoded_bytes
        .checked_mul(4)
        .and_then(|length| length.checked_add(2))
        .ok_or_else(verification_failed)?
        / 3;
    if encoded.len() > max_encoded_bytes {
        return Err(verification_failed());
    }
    let decoded = Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| verification_failed())?);
    // RFC 7517 Base64url members use their canonical, unpadded spelling.
    let canonical = Zeroizing::new(bytes_to_base64url(&decoded));
    if decoded.is_empty() || decoded.len() > max_decoded_bytes || canonical.as_str() != encoded {
        return Err(verification_failed());
    }
    Ok(decoded)
}

fn verify_p256(key: &FederationSigningJwk, input: &[u8], signature: &[u8]) -> OauthResult<()> {
    let x = component(key.x.as_deref(), P256_COORDINATE_BYTES)?;
    let y = component(key.y.as_deref(), P256_COORDINATE_BYTES)?;
    if x.len() != P256_COORDINATE_BYTES || y.len() != P256_COORDINATE_BYTES {
        return Err(verification_failed());
    }
    let mut sec1 = Zeroizing::new(Vec::new());
    sec1.try_reserve_exact(P256_SEC1_BYTES)
        .map_err(|_| crate::error::OauthError::new(crate::error::Reason::InvalidString))?;
    sec1.push(SEC1_UNCOMPRESSED);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    verify_p256_jose_prehash(signature, input, &sec1).map_err(|error| {
        let reason = Reason::VerificationFailed;
        OauthError::with_upstream(reason, UpstreamFailure::jose(error.reason(), reason.into()))
    })
}

fn verify_rsa(
    key: &FederationSigningJwk,
    hash: RsaHash,
    pss_salt: Option<usize>,
    signing_input: &[u8],
    signature: &[u8],
) -> OauthResult<()> {
    require_type(key, "RSA", None)?;
    let n = component(key.n.as_deref(), MAX_RSA_MODULUS_BYTES)?;
    let e = component(key.e.as_deref(), MAX_RSA_EXPONENT_BYTES)?;
    if n.first() == Some(&0) || e.first() == Some(&0) {
        return Err(verification_failed());
    }
    let key = RsaPublicKey {
        modulus: UintRef::new(&n).map_err(|_| verification_failed())?,
        exponent: UintRef::new(&e).map_err(|_| verification_failed())?,
    };
    let der = Zeroizing::new(key.to_der().map_err(|_| verification_failed())?);
    let encoding = RsaPublicKeyDerEncoding::Pkcs1;
    match pss_salt {
        None => verify_rsa_pkcs1v15(&der, encoding, hash, signing_input, signature),
        Some(salt_len) => verify_rsa_pss(
            &der,
            encoding,
            RsaPssParams {
                message_hash: hash,
                mgf1_hash: hash,
                salt_len,
            },
            signing_input,
            signature,
        ),
    }
    .map_err(|_| verification_failed())
}
