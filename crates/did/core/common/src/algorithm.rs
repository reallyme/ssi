// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::str::FromStr;

use crate::IdentityCoreError;

include!("generated/algorithm_models_api.rs");

include!("generated/algorithm_methods_api.rs");

impl Algorithm {
    fn canonical_name_impl(&self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::X25519 => "X25519",
            Algorithm::P256 => "P-256",
            Algorithm::Secp256k1 => "secp256k1",
            Algorithm::MlDsa87 => "ML-DSA-87",
            Algorithm::MlKem768 => "ML-KEM-768",
            Algorithm::MlKem1024 => "ML-KEM-1024",
            Algorithm::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Algorithm::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
        }
    }
}

/// STRICT parsing only.
///
/// This intentionally accepts **only canonical identity spellings**.
/// All tolerant / external parsing belongs in `algorithm_map.rs`.
impl FromStr for Algorithm {
    type Err = IdentityCoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Ed25519" => Ok(Algorithm::Ed25519),
            "X25519" => Ok(Algorithm::X25519),
            "P-256" => Ok(Algorithm::P256),
            "secp256k1" => Ok(Algorithm::Secp256k1),
            "ML-DSA-87" => Ok(Algorithm::MlDsa87),
            "ML-KEM-768" => Ok(Algorithm::MlKem768),
            "ML-KEM-1024" => Ok(Algorithm::MlKem1024),
            "SLH-DSA-SHA2-128s" => Ok(Algorithm::SlhDsaSha2_128s),
            "SLH-DSA-SHA2-256s" => Ok(Algorithm::SlhDsaSha2_256s),
            _ => Err(IdentityCoreError::AlgorithmNotAllowed),
        }
    }
}

/// Ergonomic strict conversion with error message.
impl TryFrom<&str> for Algorithm {
    type Error = IdentityCoreError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Algorithm::from_str(s)
    }
}

/// Canonical identity string conversion.
///
/// WARNING This must NOT be used for VC / JOSE / DID output.
impl From<Algorithm> for &'static str {
    fn from(a: Algorithm) -> Self {
        a.canonical_name()
    }
}

use reallyme_ssi_proto::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel;

impl TryFrom<Algorithm> for LegacyAlgorithmJsonLabel {
    type Error = IdentityCoreError;

    fn try_from(algorithm: Algorithm) -> Result<Self, Self::Error> {
        Self::from_crypto_algorithm_identifier(&algorithm.to_proto())
            .ok_or(IdentityCoreError::AlgorithmNotAllowed)
    }
}

impl TryFrom<LegacyAlgorithmJsonLabel> for Algorithm {
    type Error = IdentityCoreError;

    fn try_from(label: LegacyAlgorithmJsonLabel) -> Result<Self, Self::Error> {
        let canonical = label
            .crypto_algorithm_identifier()
            .ok_or(IdentityCoreError::AlgorithmNotAllowed)?;
        Self::from_proto(&canonical)
    }
}
