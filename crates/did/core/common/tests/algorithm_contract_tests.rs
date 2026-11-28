// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic algorithm admission uses the shared cryptographic identifier.
#![allow(clippy::unwrap_used)]

use reallyme_ssi_core::{Algorithm, IdentityCoreError};
use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as Choice, CryptoAlgorithmIdentifier,
    KemAlgorithm, KeyAgreementAlgorithm, SignatureAlgorithm,
};

#[test]
fn all_supported_algorithms_round_trip_through_the_crypto_contract() {
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::X25519,
        Algorithm::P256,
        Algorithm::Secp256k1,
        Algorithm::MlDsa87,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
    ] {
        let wire = algorithm.to_proto();
        assert_eq!(Algorithm::from_proto(&wire).unwrap(), algorithm);
    }
}

#[test]
fn missing_unknown_unspecified_and_unsupported_algorithms_fail_closed() {
    for algorithm in [
        None,
        Some(Choice::Signature(0.into())),
        Some(Choice::Signature(i32::MAX.into())),
        Some(Choice::Signature(
            SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_P384_SHA384.into(),
        )),
        Some(Choice::KeyAgreement(
            KeyAgreementAlgorithm::KEY_AGREEMENT_ALGORITHM_P256_ECDH.into(),
        )),
        Some(Choice::KeyAgreement(i32::MAX.into())),
        Some(Choice::Kem(KemAlgorithm::KEM_ALGORITHM_ML_KEM_512.into())),
        Some(Choice::Kem(i32::MAX.into())),
        Some(Choice::Aead(0.into())),
    ] {
        let wire = CryptoAlgorithmIdentifier { algorithm };
        assert!(matches!(
            Algorithm::from_proto(&wire),
            Err(IdentityCoreError::AlgorithmNotAllowed)
        ));
    }
}
