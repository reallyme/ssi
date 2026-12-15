// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    credential_signing_payload, validate_credential_envelope,
    validate_credential_unsigned_envelope, CredentialEnvelope, CredentialError,
    CredentialSignatureReason, IssuerIdentifier,
};
use reallyme_credential_claims::{
    public_key_bytes, CredentialAlgorithm, KeyAssurance, KeyReference, PublicKeyRef, Signature,
};
use reallyme_crypto::{
    core::{
        contract_constants::{ml_dsa_44, ml_dsa_65, ml_dsa_87},
        Algorithm, CryptoError,
    },
    dispatch,
    p256::{
        p256_ecdsa_der_to_jose_signature, p256_ecdsa_jose_signature_to_der,
        P256_ECDSA_JOSE_SIGNATURE_LEN,
    },
};
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use zeroize::Zeroizing;

const MAX_LEGACY_SIGNATURE_BYTES: usize = 8192;
#[cfg(any(feature = "native", feature = "wasm"))]
const P256_COMPRESSED_SEC1_BYTES: usize = 33;
// CBOR fields may arrive before the key tag. Bound allocation here, then
// enforce the tag-specific length once the key has been decoded.
#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) const MAX_WIRE_SIGNATURE_BYTES: usize =
    reallyme_crypto::core::contract_constants::slh_dsa::SLH_DSA_256F_SIGNATURE_LEN;

pub(crate) fn fixed_signature_size(algorithm: Algorithm) -> Option<usize> {
    match algorithm {
        Algorithm::MlDsa44 => Some(ml_dsa_44::ML_DSA_44_SIGNATURE_LEN),
        Algorithm::MlDsa65 => Some(ml_dsa_65::ML_DSA_65_SIGNATURE_LEN),
        Algorithm::MlDsa87 => Some(ml_dsa_87::ML_DSA_87_SIGNATURE_LEN),
        _ => algorithm.slh_dsa_sizes().map(|sizes| sizes.signature),
    }
}

pub(crate) fn signature_length_matches(algorithm: CredentialAlgorithm, length: usize) -> bool {
    match algorithm
        .crypto_signature_algorithm()
        .and_then(fixed_signature_size)
    {
        Some(expected) => length == expected,
        None => (1..=MAX_LEGACY_SIGNATURE_BYTES).contains(&length),
    }
}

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
        issuer_identifier: &IssuerIdentifier,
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
    let verification_key = signer.verification_key();
    bind_public_key_issuer(&envelope.issuer_identifier, verification_key)?;
    let payload = Zeroizing::new(credential_signing_payload(envelope)?);
    let raw_rs = signer.sign_credential_payload(payload.as_slice())?;
    let signature = Signature {
        verification_key: verification_key.clone(),
        raw_rs,
    };
    crate::validate::validate_signature(&signature)?;
    envelope.issuer_signature = signature;
    Ok(())
}

/// Verify the issuer signature over the credential's canonical payload.
pub fn verify_credential_issuer_signature(
    envelope: &CredentialEnvelope,
    verifier: &dyn CredentialIssuerVerifier,
) -> Result<(), CredentialError> {
    validate_credential_envelope(envelope)?;
    let payload = Zeroizing::new(credential_signing_payload(envelope)?);
    verifier.verify_credential_payload(
        &envelope.issuer_identifier,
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
        let algorithm = self
            .verification_key
            .alg
            .crypto_signature_algorithm()
            .ok_or(CredentialError::Signature(
                CredentialSignatureReason::UnsupportedAlgorithm,
            ))?;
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
        issuer_reference: &IssuerIdentifier,
        verification_key: &PublicKeyRef,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), CredentialError> {
        if self.expected_verification_key != verification_key {
            return Err(CredentialError::Signature(
                CredentialSignatureReason::VerificationMethodMismatch,
            ));
        }
        if matches!(issuer_reference, IssuerIdentifier::PublicKey(_)) {
            bind_public_key_issuer(issuer_reference, verification_key)?;
            let declared = public_key_bytes(verification_key).map_err(CredentialError::Claims)?;
            let declared = Zeroizing::new(declared);
            if !same_issuer_key(verification_key.alg, &declared, self.public_key)? {
                return Err(issuer_key_mismatch());
            }
        }
        let algorithm =
            verification_key
                .alg
                .crypto_signature_algorithm()
                .ok_or(CredentialError::Signature(
                    CredentialSignatureReason::UnsupportedAlgorithm,
                ))?;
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

pub(crate) fn bind_public_key_issuer(
    issuer: &IssuerIdentifier,
    verification_key: &PublicKeyRef,
) -> Result<(), CredentialError> {
    let IssuerIdentifier::PublicKey(identity) = issuer else {
        return Ok(());
    };
    if identity.alg != verification_key.alg {
        return Err(issuer_key_mismatch());
    }
    if identity.alg.crypto_signature_algorithm().is_none() {
        return Err(CredentialError::Signature(
            CredentialSignatureReason::UnsupportedAlgorithm,
        ));
    }
    let identity_key = PublicKeyRef {
        alg: identity.alg,
        reference: KeyReference::DirectPublicKey,
        public_key: identity.public_key.clone(),
        assurance: KeyAssurance::None,
    };
    let identity_key =
        Zeroizing::new(public_key_bytes(&identity_key).map_err(CredentialError::Claims)?);
    let verification_bytes =
        Zeroizing::new(public_key_bytes(verification_key).map_err(CredentialError::Claims)?);
    if !same_issuer_key(identity.alg, &identity_key, &verification_bytes)? {
        return Err(issuer_key_mismatch());
    }
    Ok(())
}

fn same_issuer_key(
    algorithm: CredentialAlgorithm,
    expected: &[u8],
    actual: &[u8],
) -> Result<bool, CredentialError> {
    if expected == actual {
        return Ok(true);
    }
    #[cfg(any(feature = "native", feature = "wasm"))]
    {
        if algorithm == CredentialAlgorithm::P256 {
            // Both compressed and uncompressed SEC1 encode the same point.
            fn compress(point: &[u8]) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
                let compressed = if point.len() == P256_COMPRESSED_SEC1_BYTES {
                    Zeroizing::new(point.to_vec())
                } else {
                    reallyme_crypto::p256::compress_public_key(point)
                        .map(Zeroizing::new)
                        .map_err(|_| issuer_key_mismatch())?
                };
                Ok(compressed)
            }
            return Ok(compress(expected)? == compress(actual)?);
        }
        if matches!(
            algorithm,
            CredentialAlgorithm::Secp256k1 | CredentialAlgorithm::Es256kRecovery
        ) {
            let normalize = |point| {
                reallyme_crypto::secp256k1::decode_public_key(point)
                    .map(Zeroizing::new)
                    .map_err(|_| issuer_key_mismatch())
            };
            return Ok(normalize(expected)? == normalize(actual)?);
        }
    }
    #[cfg(not(any(feature = "native", feature = "wasm")))]
    let _ = algorithm;
    Ok(false)
}

const fn issuer_key_mismatch() -> CredentialError {
    CredentialError::Signature(CredentialSignatureReason::VerificationMethodMismatch)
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
