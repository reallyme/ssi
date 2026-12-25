// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind Client Attestation verification to its Client Instance Key.

use core::fmt;

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::legacy_oauth::LegacyClientAttestationBindingClaims;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::dpop::jwk_thumbprint;
use crate::error::{OauthError, OauthResult, Reason};
use crate::jwt::{decode_compact_jwt, CompactJwt};
use crate::validation::{validate_asymmetric_jose_alg, validate_token};

const COMMON_PUBLIC_JWK_MEMBERS: &[&str] = &["kty", "use", "key_ops", "alg", "kid"];

include!("generated/bind_attested_client_key_models_api.rs");

impl fmt::Debug for AttestedClientKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttestedClientKey([REDACTED])")
    }
}

impl Zeroize for AttestedClientKey {
    fn zeroize(&mut self) {
        self.client_id.zeroize();
        self.public_jwk.zeroize();
        self.thumbprint.zeroize();
        self.thumbprint_sha256.zeroize();
    }
}

impl Drop for AttestedClientKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AttestedClientKey {}

include!("generated/bind_attested_client_key_methods_api.rs");

impl AttestedClientKey {
    fn public_jwk_impl(&self) -> &LegacyJsonValue {
        &self.public_jwk
    }

    fn thumbprint_impl(&self) -> &str {
        &self.thumbprint
    }

    fn thumbprint_sha256_impl(&self) -> &[u8; 32] {
        &self.thumbprint_sha256
    }

    /// OAuth client identifier authenticated by the attestation `sub` claim.
    #[must_use]
    pub(crate) fn client_id(&self) -> &str {
        self.client_id.as_str()
    }

    fn permits_algorithm_impl(&self, algorithm: &str) -> bool {
        public_jwk_permits_algorithm(&self.public_jwk, algorithm)
    }

    pub(crate) fn from_client_attestation(client_attestation: &CompactJwt) -> OauthResult<Self> {
        let invalid = OauthError::new(Reason::InvalidClientAttestation);
        let (_header, claims, signature): (
            reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue,
            LegacyClientAttestationBindingClaims,
            Vec<u8>,
        ) = decode_compact_jwt(client_attestation).map_err(|_| invalid)?;
        drop(Zeroizing::new(signature));
        let confirmation = claims.cnf.as_option().ok_or(invalid)?;
        let jwk = confirmation.jwk.as_option().ok_or(invalid)?;
        let public_jwk = jwk.clone();
        // Install the public boundary's owner before key validation. Both
        // malformed claims and invalid keys now wipe on every error path.
        let mut key = Self {
            client_id: claims.sub.as_ref().to_owned(),
            public_jwk,
            thumbprint: String::new(),
            thumbprint_sha256: [0; 32],
        };
        validate_token(&key.client_id).map_err(|_| invalid)?;
        key.thumbprint = validate_attested_public_jwk(&key.public_jwk)?;
        let decoded_thumbprint =
            Zeroizing::new(base64url_to_bytes(&key.thumbprint).map_err(|_| invalid)?);
        key.thumbprint_sha256 =
            <[u8; 32]>::try_from(decoded_thumbprint.as_slice()).map_err(|_| invalid)?;
        Ok(key)
    }
}

fn validate_attested_public_jwk(jwk: &LegacyJsonValue) -> OauthResult<String> {
    validate_public_signature_jwk(jwk, None, Reason::InvalidClientAttestation)?;
    jwk_thumbprint(jwk).map_err(|_| OauthError::new(Reason::InvalidClientAttestation))
}

pub(crate) fn validate_public_signature_jwk(
    jwk: &LegacyJsonValue,
    expected_algorithm: Option<&str>,
    failure: Reason,
) -> OauthResult<()> {
    let object = jwk.as_object().ok_or(OauthError::new(failure))?;
    let key_specific_members: &[&str] = match object.get("kty").and_then(LegacyJsonValue::as_str) {
        Some("EC") => &["crv", "x", "y"],
        Some("OKP") => &["crv", "x"],
        Some("RSA") => &["n", "e"],
        _ => return Err(OauthError::new(failure)),
    };
    // RFC 7638 hashes only the required public members. Reject every other
    // key-specific or indirection member (including private parameters, `k`,
    // `x5c`, `x5u`, and `jku`) so an adapter cannot verify with material that
    // the attestation's thumbprint did not bind.
    if object.keys().any(|member| {
        !COMMON_PUBLIC_JWK_MEMBERS.contains(&member.as_str())
            && !key_specific_members.contains(&member.as_str())
    }) || key_specific_members.iter().any(|member| {
        object
            .get(member)
            .and_then(LegacyJsonValue::as_str)
            .is_none_or(str::is_empty)
    }) {
        return Err(OauthError::new(failure));
    }
    if let Some(usage) = object.get("use") {
        if usage.as_str() != Some("sig") {
            return Err(OauthError::new(failure));
        }
    }
    if let Some(operations) = object.get("key_ops") {
        let operations = operations.as_array().ok_or(OauthError::new(failure))?;
        if operations.len() != 1
            || operations.first().and_then(LegacyJsonValue::as_str) != Some("verify")
        {
            return Err(OauthError::new(failure));
        }
    }
    if let Some(algorithm) = object.get("alg") {
        let algorithm = algorithm.as_str().ok_or(OauthError::new(failure))?;
        validate_asymmetric_jose_alg(algorithm).map_err(|_| OauthError::new(failure))?;
        if expected_algorithm.is_some_and(|expected| expected != algorithm) {
            return Err(OauthError::new(failure));
        }
    }
    if expected_algorithm.is_some_and(|algorithm| !public_jwk_permits_algorithm(jwk, algorithm)) {
        return Err(OauthError::new(failure));
    }
    Ok(())
}

fn public_jwk_permits_algorithm(jwk: &LegacyJsonValue, algorithm: &str) -> bool {
    let Some(object) = jwk.as_object() else {
        return false;
    };
    if object
        .get("alg")
        .is_some_and(|declared| declared.as_str() != Some(algorithm))
    {
        return false;
    }
    matches!(
        (
            object.get("kty").and_then(LegacyJsonValue::as_str),
            object.get("crv").and_then(LegacyJsonValue::as_str),
            algorithm,
        ),
        (Some("EC"), Some("P-256"), "ES256")
            | (Some("EC"), Some("P-384"), "ES384")
            | (Some("EC"), Some("P-521"), "ES512")
            | (Some("EC"), Some("secp256k1"), "ES256K")
            | (Some("OKP"), Some("Ed25519" | "Ed448"), "EdDSA")
            | (
                Some("RSA"),
                _,
                "PS256" | "PS384" | "PS512" | "RS256" | "RS384" | "RS512"
            )
    )
}
