// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::Algorithm as IdentityAlgorithm;
use reallyme_crypto::core::Algorithm as CryptoAlgorithm;
use reallyme_crypto::dispatch::{generate_keypair, public_key_to_multikey};
use zeroize::Zeroizing;

use crate::error::{CanonicalStateViolation, DidCoreError};

/// Convert identity algorithm → crypto algorithm.
///
/// This mapping is *intentionally explicit*.
/// DID Core is the ONLY layer allowed to do this.
pub(crate) fn map_identity_to_crypto_alg(
    alg: IdentityAlgorithm,
) -> Result<CryptoAlgorithm, DidCoreError> {
    match alg {
        IdentityAlgorithm::Ed25519 => Ok(CryptoAlgorithm::Ed25519),
        IdentityAlgorithm::P256 => Ok(CryptoAlgorithm::P256),
        IdentityAlgorithm::Secp256k1 => Ok(CryptoAlgorithm::Secp256k1),
        IdentityAlgorithm::MlDsa87 => Ok(CryptoAlgorithm::MlDsa87),
        IdentityAlgorithm::SlhDsaSha2_128s => Ok(CryptoAlgorithm::SlhDsaSha2_128s),
        IdentityAlgorithm::SlhDsaSha2_256s => Ok(CryptoAlgorithm::SlhDsaSha2_256s),
        IdentityAlgorithm::X25519 => Ok(CryptoAlgorithm::X25519),
        IdentityAlgorithm::MlKem768 => Ok(CryptoAlgorithm::MlKem768),
        IdentityAlgorithm::MlKem1024 => Ok(CryptoAlgorithm::MlKem1024),
        _ => Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::UnsupportedVerificationMethodAlgorithm,
        )),
    }
}

/// Generate a keypair for a DID algorithm.
pub fn generate_keypair_for_algorithm(
    alg: IdentityAlgorithm,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), DidCoreError> {
    let crypto_alg = map_identity_to_crypto_alg(alg)?;
    let (public_key, secret_key) = generate_keypair(crypto_alg).map_err(|error| {
        DidCoreError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                error.reason(),
                (CanonicalStateViolation::KeypairGeneration).into(),
            ),
        )
    })?;
    Ok((public_key, secret_key))
}

/// Encode a public key as multikey for a DID algorithm.
pub fn public_key_to_multikey_for_algorithm(
    alg: IdentityAlgorithm,
    public: &[u8],
) -> Result<String, DidCoreError> {
    if matches!(
        alg,
        IdentityAlgorithm::SlhDsaSha2_128s | IdentityAlgorithm::SlhDsaSha2_256s
    ) {
        return identity_core_primitives::did_multikey::encode_slh_did_multikey(alg, public)
            .map_err(|_| {
                DidCoreError::InvalidCanonicalState(CanonicalStateViolation::MultikeyEncoding)
            });
    }
    let crypto_alg = map_identity_to_crypto_alg(alg)?;
    public_key_to_multikey(crypto_alg, public).map_err(|error| {
        DidCoreError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                error.reason(),
                (CanonicalStateViolation::MultikeyEncoding).into(),
            ),
        )
    })
}
