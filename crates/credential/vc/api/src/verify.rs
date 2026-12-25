// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use crypto_core::Algorithm as CryptoAlg;
use identity_core_primitives::Algorithm as IdentityAlgorithm;

use reallyme_credential::committed::{
    model::{CredentialEnvelope, SubjectPrivateBundle},
    verify::{verify_credential as core_verify_credential, VerifyResult},
};

use crate::error::VcApiError;

fn map_identity_to_crypto_alg(alg: IdentityAlgorithm) -> Result<CryptoAlg, VcApiError> {
    match alg {
        IdentityAlgorithm::Ed25519 => Ok(CryptoAlg::Ed25519),
        IdentityAlgorithm::P256 => Ok(CryptoAlg::P256),
        IdentityAlgorithm::Secp256k1 => Ok(CryptoAlg::Secp256k1),
        _ => Err(VcApiError::InvalidIssuer),
    }
}

include!("generated/verify_operations_api.rs");

fn validate_credential_impl(
    envelope: &CredentialEnvelope,
    issuer_alg: CryptoAlg,
    issuer_public_key: &[u8],
    subject_bundle: Option<&SubjectPrivateBundle>,
) -> Result<VerifyResult, VcApiError> {
    core_verify_credential(envelope, issuer_alg, issuer_public_key, subject_bundle)
        .map_err(VcApiError::from)
}

fn validate_credential_with_identity_algorithm_impl(
    envelope: &CredentialEnvelope,
    issuer_alg: IdentityAlgorithm,
    issuer_public_key: &[u8],
    subject_bundle: Option<&SubjectPrivateBundle>,
) -> Result<VerifyResult, VcApiError> {
    let crypto_alg = map_identity_to_crypto_alg(issuer_alg)?;
    validate_credential(envelope, crypto_alg, issuer_public_key, subject_bundle)
}

fn verify_credential_signature_impl(
    envelope: &CredentialEnvelope,
    issuer_alg: CryptoAlg,
    issuer_public_key: &[u8],
) -> Result<(), VcApiError> {
    core_verify_credential(envelope, issuer_alg, issuer_public_key, None)
        .map(|_| ())
        .map_err(VcApiError::from)
}

fn verify_credential_signature_with_identity_algorithm_impl(
    envelope: &CredentialEnvelope,
    issuer_alg: IdentityAlgorithm,
    issuer_public_key: &[u8],
) -> Result<(), VcApiError> {
    let crypto_alg = map_identity_to_crypto_alg(issuer_alg)?;
    verify_credential_signature(envelope, crypto_alg, issuer_public_key)
}
