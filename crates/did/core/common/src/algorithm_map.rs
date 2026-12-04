// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Centralized algorithm mapping.
//!
//! ## Design principles
//!
//! * `Algorithm` is **semantic** — it has no inherent string form.
//! * String representations are **namespace-specific vocabulary**.
//! * Generated legacy labels preserve the established namespace spellings.
//!
//! This adapter binds semantic algorithms to their schema-owned wire labels.
//!
//! ### Supported namespaces
//!
//! | Namespace | Purpose | Canonical form |
//! |------------------|----------------------------------------|----------------|
//! | DID / policy | DID Documents, UpdatePolicy, EU ID 2.0 | `Ed25519`, `P-256` |
//! | VC / JOSE | JWS, JWT, VC proofs | `EdDSA`, `ES256` |
//!
//! Call sites **must explicitly choose** the namespace they emit.

use crate::{Algorithm, IdentityCoreError};
use reallyme_ssi_proto::generated::legacy_did_attestation::CoreAttestationAlgorithm as DidAlgorithm;
use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as Choice, CryptoAlgorithmIdentifier,
    KemAlgorithm, KeyAgreementAlgorithm, SignatureAlgorithm,
};

/// Collision-resistant JOSE identifier for the did:me v1 SLH-DSA-SHA2-256s CID suite.
pub const DID_ME_SLH_DSA_SHA2_256S_JOSE_ALG: &str =
    "https://did-me.org/spec/v1/#cryptosuite-slh-dsa-sha2-256s-jws-cid-2026";

// ============================================================
// DID strings → Semantic Algorithm
// ============================================================

/// Parse a canonical DID/policy algorithm string into a semantic `Algorithm`.
///
/// Algorithm namespaces are intentionally not interchangeable. Accepting JOSE
/// names or casing aliases here makes a malformed DID document appear valid
/// and prevents callers from detecting contract drift.
pub fn alg_str_to_alg(s: &str) -> Result<Algorithm, IdentityCoreError> {
    match s {
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ED25519_JSON_NAME => Ok(Algorithm::Ed25519),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_X25519_JSON_NAME => Ok(Algorithm::X25519),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_P256_JSON_NAME => Ok(Algorithm::P256),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_SECP256K1_JSON_NAME => Ok(Algorithm::Secp256k1),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ML_DSA87_JSON_NAME => Ok(Algorithm::MlDsa87),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ML_KEM768_JSON_NAME => Ok(Algorithm::MlKem768),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ML_KEM1024_JSON_NAME => Ok(Algorithm::MlKem1024),
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_128S_JSON_NAME => {
            Ok(Algorithm::SlhDsaSha2_128s)
        }
        DidAlgorithm::CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_256S_JSON_NAME => {
            Ok(Algorithm::SlhDsaSha2_256s)
        }
        _ => Err(IdentityCoreError::AlgorithmNotAllowed),
    }
}

/// Parse a **VC / JOSE** algorithm string into a semantic `Algorithm`.
///
/// This parser is intentionally **strict**: it only accepts the canonical VC/JOSE spellings.
/// Use this at verification boundaries that must not accept curve / key-type names.
pub fn vc_alg_str_to_alg(s: &str) -> Result<Algorithm, IdentityCoreError> {
    match s {
        "EdDSA" => Ok(Algorithm::Ed25519),
        "ES256" => Ok(Algorithm::P256),
        "ES256K" => Ok(Algorithm::Secp256k1),
        "X25519" => Ok(Algorithm::X25519),
        "ML-DSA-87" => Ok(Algorithm::MlDsa87),
        "ML-KEM-768" => Ok(Algorithm::MlKem768),
        "ML-KEM-1024" => Ok(Algorithm::MlKem1024),
        "SLH-DSA-SHA2-128s" => Ok(Algorithm::SlhDsaSha2_128s),
        DID_ME_SLH_DSA_SHA2_256S_JOSE_ALG => Ok(Algorithm::SlhDsaSha2_256s),
        _ => Err(IdentityCoreError::AlgorithmNotAllowed),
    }
}

// ============================================================
// Semantic Algorithm → Namespace-specific canonical strings
// ============================================================

/// Semantic Algorithm → canonical **VC / JOSE** algorithm string.
///
/// Used for:
/// * JWS / JWT headers
/// * Verifiable Credential proofs
///
/// This must never be used in DID Documents or policies.
pub fn alg_to_vc_alg_str(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::Ed25519 => "EdDSA",
        Algorithm::P256 => "ES256",
        Algorithm::Secp256k1 => "ES256K",
        Algorithm::X25519 => "X25519",
        Algorithm::MlDsa87 => "ML-DSA-87",
        Algorithm::MlKem768 => "ML-KEM-768",
        Algorithm::MlKem1024 => "ML-KEM-1024",
        Algorithm::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
        Algorithm::SlhDsaSha2_256s => DID_ME_SLH_DSA_SHA2_256S_JOSE_ALG,
    }
}

/// Semantic Algorithm → canonical **DID / policy** algorithm string.
///
/// Used for:
/// * DID Documents
/// * UpdatePolicy
/// * EU ID 2.0 DID profiles
///
/// These spellings are DID-native and intentionally
/// differ from VC / JOSE terminology.
pub fn alg_to_did_alg_str(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::Ed25519 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ED25519_JSON_NAME,
        Algorithm::X25519 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_X25519_JSON_NAME,
        Algorithm::P256 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_P256_JSON_NAME,
        Algorithm::Secp256k1 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_SECP256K1_JSON_NAME,
        Algorithm::MlDsa87 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ML_DSA87_JSON_NAME,
        Algorithm::MlKem768 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ML_KEM768_JSON_NAME,
        Algorithm::MlKem1024 => DidAlgorithm::CORE_ATTESTATION_ALGORITHM_ML_KEM1024_JSON_NAME,
        Algorithm::SlhDsaSha2_128s => {
            DidAlgorithm::CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_128S_JSON_NAME
        }
        Algorithm::SlhDsaSha2_256s => {
            DidAlgorithm::CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_256S_JSON_NAME
        }
    }
}

impl Algorithm {
    /// Map the supported semantic subset into the shared cryptographic contract.
    pub fn to_proto(self) -> CryptoAlgorithmIdentifier {
        let algorithm = match self {
            Self::Ed25519 => {
                Choice::Signature(SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519.into())
            }
            Self::P256 => {
                Choice::Signature(SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_P256_SHA256.into())
            }
            Self::Secp256k1 => Choice::Signature(
                SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_SECP256K1_SHA256.into(),
            ),
            Self::MlDsa87 => {
                Choice::Signature(SignatureAlgorithm::SIGNATURE_ALGORITHM_ML_DSA_87.into())
            }
            Self::X25519 => {
                Choice::KeyAgreement(KeyAgreementAlgorithm::KEY_AGREEMENT_ALGORITHM_X25519.into())
            }
            Self::MlKem768 => Choice::Kem(KemAlgorithm::KEM_ALGORITHM_ML_KEM_768.into()),
            Self::MlKem1024 => Choice::Kem(KemAlgorithm::KEM_ALGORITHM_ML_KEM_1024.into()),
            Self::SlhDsaSha2_128s => {
                Choice::Signature(SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S.into())
            }
            Self::SlhDsaSha2_256s => {
                Choice::Signature(SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S.into())
            }
        };
        CryptoAlgorithmIdentifier {
            algorithm: Some(algorithm),
        }
    }

    /// Reject unknown, unspecified and unsupported cryptographic algorithms.
    pub fn from_proto(value: &CryptoAlgorithmIdentifier) -> Result<Self, IdentityCoreError> {
        match value.algorithm.as_ref() {
            Some(Choice::Signature(value)) => match value.as_known() {
                Some(SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519) => Ok(Self::Ed25519),
                Some(SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_P256_SHA256) => Ok(Self::P256),
                Some(SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_SECP256K1_SHA256) => {
                    Ok(Self::Secp256k1)
                }
                Some(SignatureAlgorithm::SIGNATURE_ALGORITHM_ML_DSA_87) => Ok(Self::MlDsa87),
                Some(SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S) => {
                    Ok(Self::SlhDsaSha2_128s)
                }
                Some(SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S) => {
                    Ok(Self::SlhDsaSha2_256s)
                }
                _ => Err(IdentityCoreError::AlgorithmNotAllowed),
            },
            Some(Choice::KeyAgreement(value))
                if value.as_known()
                    == Some(KeyAgreementAlgorithm::KEY_AGREEMENT_ALGORITHM_X25519) =>
            {
                Ok(Self::X25519)
            }
            Some(Choice::Kem(value)) => match value.as_known() {
                Some(KemAlgorithm::KEM_ALGORITHM_ML_KEM_768) => Ok(Self::MlKem768),
                Some(KemAlgorithm::KEM_ALGORITHM_ML_KEM_1024) => Ok(Self::MlKem1024),
                _ => Err(IdentityCoreError::AlgorithmNotAllowed),
            },
            _ => Err(IdentityCoreError::AlgorithmNotAllowed),
        }
    }
}

#[cfg(test)]
#[path = "algorithm_map_tests.rs"]
mod tests;
