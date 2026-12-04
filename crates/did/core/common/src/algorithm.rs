// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::str::FromStr;

use crate::IdentityCoreError;

/// Cryptographic algorithms supported by the identity system.
///
/// This enum represents **semantic algorithms**, not encodings,
/// spellings, namespaces, or wire formats.
///
/// Design rules:
/// - No string literals beyond canonical identity meaning
/// - No VC / JOSE / DID / Proto knowledge
/// - No wire or serialization vocabulary
///
/// All external representations MUST be handled by
/// `algorithm_map.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// Ed25519 signing keys.
    Ed25519,

    /// X25519 key agreement keys.
    X25519,

    /// NIST P-256 signing keys.
    P256,

    /// secp256k1 signing keys.
    Secp256k1,

    /// ML-DSA-87 post-quantum signing keys.
    MlDsa87,

    /// ML-KEM-768 post-quantum KEM keys.
    MlKem768,

    /// ML-KEM-1024 post-quantum KEM keys.
    MlKem1024,

    /// SLH-DSA-SHA2-128s Category 1 signing keys.
    SlhDsaSha2_128s,

    /// SLH-DSA-SHA2-256s Category 5 signing keys.
    SlhDsaSha2_256s,
}

impl Algorithm {
    /// Canonical identity-level name.
    ///
    /// WARNING This is NOT a VC/JWS or proto string.
    /// It is only suitable for internal diagnostics or logging.
    pub fn canonical_name(&self) -> &'static str {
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

// Wire labels and their canonical cryptographic identities are schema-owned.
impl serde::Serialize for Algorithm {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = reallyme_ssi_proto::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel::from_crypto_algorithm_identifier(&self.to_proto())
            .ok_or_else(|| serde::ser::Error::custom(IdentityCoreError::AlgorithmNotAllowed))?;
        value.serialize_legacy(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Algorithm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = reallyme_ssi_proto::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel::deserialize_legacy(deserializer)?;
        let canonical = value
            .crypto_algorithm_identifier()
            .ok_or_else(|| serde::de::Error::custom(IdentityCoreError::AlgorithmNotAllowed))?;
        Self::from_proto(&canonical).map_err(serde::de::Error::custom)
    }
}
