// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::CredentialAlgorithm;
use reallyme_crypto::core::Algorithm;

const SIGNATURE_ALGORITHMS: [(CredentialAlgorithm, Algorithm); 12] = [
    (CredentialAlgorithm::Ed25519, Algorithm::Ed25519),
    (CredentialAlgorithm::P256, Algorithm::P256),
    (CredentialAlgorithm::Secp256k1, Algorithm::Secp256k1),
    (CredentialAlgorithm::MlDsa44, Algorithm::MlDsa44),
    (CredentialAlgorithm::MlDsa65, Algorithm::MlDsa65),
    (CredentialAlgorithm::MlDsa87, Algorithm::MlDsa87),
    (
        CredentialAlgorithm::SlhDsaSha2128s,
        Algorithm::SlhDsaSha2_128s,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2128f,
        Algorithm::SlhDsaSha2_128f,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2192s,
        Algorithm::SlhDsaSha2_192s,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2192f,
        Algorithm::SlhDsaSha2_192f,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2256s,
        Algorithm::SlhDsaSha2_256s,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2256f,
        Algorithm::SlhDsaSha2_256f,
    ),
];

impl CredentialAlgorithm {
    /// Resolve the exact signature primitive used by credential issuance and verification.
    pub fn crypto_signature_algorithm(self) -> Option<Algorithm> {
        SIGNATURE_ALGORITHMS
            .iter()
            .find_map(|(credential, crypto)| (*credential == self).then_some(*crypto))
    }

    /// Resolve the credential key tag for a supported signature primitive.
    pub fn from_crypto_signature_algorithm(algorithm: Algorithm) -> Option<Self> {
        SIGNATURE_ALGORITHMS
            .iter()
            .find_map(|(credential, crypto)| (*crypto == algorithm).then_some(*credential))
    }
}
