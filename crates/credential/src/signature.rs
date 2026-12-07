// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    credential_signing_payload, validate_credential_envelope,
    validate_credential_unsigned_envelope, CredentialEnvelope, CredentialError,
    CredentialSignatureReason, PartyReference,
};
use reallyme_credential_claims::{CredentialAlgorithm, PublicKeyRef, Signature};
use reallyme_crypto::{
    core::{Algorithm, CryptoError},
    dispatch,
    p256::{
        p256_ecdsa_der_to_jose_signature, p256_ecdsa_jose_signature_to_der,
        P256_ECDSA_JOSE_SIGNATURE_LEN,
    },
};
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use zeroize::Zeroizing;

/// Issuer signer for a credential's canonical signing payload.
pub trait CredentialIssuerSigner {
    /// Public verification key and its reference, representation, and assurance.
    fn verification_key(&self) -> &PublicKeyRef;

    /// Sign the canonical credential payload.
    fn sign_credential_payload(&self, payload: &[u8]) -> Result<Vec<u8>, CredentialError>;
}

/// Issuer verifier for a credential's canonical signing payload.
pub trait CredentialIssuerVerifier {
    /// Verify an issuer signature over the canonical credential payload.
    fn verify_credential_payload(
        &self,
        issuer_reference: &PartyReference,
        verification_key: &PublicKeyRef,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), CredentialError>;
}

/// Produce and attach an issuer signature for a credential envelope.
pub fn sign_credential_envelope(
    envelope: &mut CredentialEnvelope,
    signer: &dyn CredentialIssuerSigner,
) -> Result<(), CredentialError> {
    validate_credential_unsigned_envelope(envelope)?;
    let payload = Zeroizing::new(credential_signing_payload(envelope)?);
    let raw_rs = signer.sign_credential_payload(payload.as_slice())?;
    envelope.issuer_signature = Signature {
        verification_key: signer.verification_key().clone(),
        raw_rs,
    };
    validate_credential_envelope(envelope)
}

/// Verify the issuer signature over the credential's canonical payload.
pub fn verify_credential_issuer_signature(
    envelope: &CredentialEnvelope,
    verifier: &dyn CredentialIssuerVerifier,
) -> Result<(), CredentialError> {
    validate_credential_envelope(envelope)?;
    let payload = Zeroizing::new(credential_signing_payload(envelope)?);
    verifier.verify_credential_payload(
        &envelope.issuer_reference,
        &envelope.issuer_signature.verification_key,
        payload.as_slice(),
        envelope.issuer_signature.raw_rs.as_slice(),
    )
}

/// Dispatch-backed issuer signer using ReallyMe Crypto.
pub struct DispatchCredentialIssuerSigner<'a> {
    /// Issuer private key bytes accepted by the selected ReallyMe Crypto lane.
    pub private_key: &'a [u8],

    /// Public verification key stored with the signature.
    pub verification_key: &'a PublicKeyRef,
}

impl CredentialIssuerSigner for DispatchCredentialIssuerSigner<'_> {
    fn verification_key(&self) -> &PublicKeyRef {
        self.verification_key
    }

    fn sign_credential_payload(&self, payload: &[u8]) -> Result<Vec<u8>, CredentialError> {
        let algorithm = credential_algorithm_to_crypto_algorithm(self.verification_key.alg)?;
        dispatch::sign(algorithm, self.private_key, payload).map_err(|error| {
            CredentialError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    error.reason(),
                    CredentialSignatureReason::SigningFailed.into(),
                ),
            )
        })
    }
}

/// Dispatch-backed issuer verifier using ReallyMe Crypto.
///
/// P-256 verification accepts the fixed-width signatures used by committed
/// issuance and the DER signatures produced by the direct dispatch signer.
pub struct DispatchCredentialIssuerVerifier<'a> {
    /// Issuer public key bytes accepted by the selected ReallyMe Crypto lane.
    pub public_key: &'a [u8],

    /// Expected key metadata for the supplied public key bytes.
    pub expected_verification_key: &'a PublicKeyRef,
}

impl CredentialIssuerVerifier for DispatchCredentialIssuerVerifier<'_> {
    fn verify_credential_payload(
        &self,
        _issuer_reference: &PartyReference,
        verification_key: &PublicKeyRef,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), CredentialError> {
        if self.expected_verification_key != verification_key {
            return Err(CredentialError::Signature(
                CredentialSignatureReason::VerificationMethodMismatch,
            ));
        }
        let algorithm = credential_algorithm_to_crypto_algorithm(verification_key.alg)?;
        let result = match algorithm {
            Algorithm::P256 => {
                verify_p256_credential_signature(self.public_key, payload, signature)
            }
            _ => dispatch::verify(algorithm, self.public_key, payload, signature),
        };
        result.map_err(|error| {
            CredentialError::Upstream(UpstreamFailure::crypto(
                error.reason(),
                CredentialSignatureReason::VerificationFailed.into(),
            ))
        })
    }
}

fn verify_p256_credential_signature(
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() != P256_ECDSA_JOSE_SIGNATURE_LEN {
        return dispatch::verify(Algorithm::P256, public_key, payload, signature);
    }

    // Committed issuance stores fixed-width R||S. Convert at dispatch so the
    // stored bytes and the proof transcript retain their canonical form.
    let raw_result = p256_ecdsa_jose_signature_to_der(signature)
        .and_then(|der| dispatch::verify(Algorithm::P256, public_key, payload, &der));

    // The direct issuer signer has historically stored DER. A DER signature
    // can also be 64 bytes, so length alone cannot rule out that encoding.
    if raw_result.is_err() && p256_ecdsa_der_to_jose_signature(signature).is_ok() {
        return dispatch::verify(Algorithm::P256, public_key, payload, signature);
    }
    raw_result
}

fn credential_algorithm_to_crypto_algorithm(
    algorithm: CredentialAlgorithm,
) -> Result<Algorithm, CredentialError> {
    match algorithm {
        CredentialAlgorithm::Ed25519 => Ok(Algorithm::Ed25519),
        CredentialAlgorithm::P256 => Ok(Algorithm::P256),
        CredentialAlgorithm::Secp256k1 => Ok(Algorithm::Secp256k1),
        CredentialAlgorithm::MlDsa44 => Ok(Algorithm::MlDsa44),
        CredentialAlgorithm::MlDsa65 => Ok(Algorithm::MlDsa65),
        CredentialAlgorithm::MlDsa87 => Ok(Algorithm::MlDsa87),
        CredentialAlgorithm::Unspecified
        | CredentialAlgorithm::X25519
        | CredentialAlgorithm::Es256kRecovery
        | CredentialAlgorithm::MlKem768
        | CredentialAlgorithm::MlKem1024 => Err(CredentialError::Signature(
            CredentialSignatureReason::UnsupportedAlgorithm,
        )),
        _ => Err(CredentialError::Signature(
            CredentialSignatureReason::UnsupportedAlgorithm,
        )),
    }
}
