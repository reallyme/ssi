// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind an X.509-identified credential issuer to the key that signed it.
//!
//! This module establishes only that the envelope is internally consistent:
//! the signing key comes from the issuer's leaf certificate, that certificate
//! is the issuer the envelope names, and the presented certification path
//! starts with it. Whether the path chains to a trusted anchor is a trust
//! decision the caller makes before relying on the returned key.

use reallyme_credential_claims::{public_key_bytes, KeyAssurance, KeyReference};
use reallyme_crypto::sha2::digest as sha2_256_digest;
use reallyme_trust_x509::{parse_cert_der, MAX_X509_CHAIN_CERTIFICATES};

use crate::{
    validate_credential_envelope, CredentialEnvelope, CredentialError, CredentialInvalidReason,
    CredentialSignatureReason, IssuerIdentifier, X509SubjectReference,
};

/// Issuer key material taken from an X.509-identified credential issuer.
///
/// The key is bound to the envelope but not yet trusted. Validate
/// `certification_path` against the deployment's trust anchors before using
/// `public_key` to verify the issuer signature.
pub struct X509IssuerKey {
    /// Presented certification path, leaf first, exactly as carried by the envelope.
    pub certification_path: Vec<Vec<u8>>,
    /// Leaf certificate public key in the form accepted by the issuer verifier.
    pub public_key: Vec<u8>,
}

/// Take the issuer key from an envelope whose issuer is an X.509 subject.
///
/// The envelope must name its issuer with an X.509 subject reference, reference
/// its verification key by the issuer's leaf certificate, and carry a
/// certification path that starts with that certificate.
pub fn bind_x509_issuer_key(
    envelope: &CredentialEnvelope,
) -> Result<X509IssuerKey, CredentialError> {
    validate_credential_envelope(envelope)?;
    let key = &envelope.issuer_signature.verification_key;
    let invalid_key =
        || CredentialError::InvalidInput(CredentialInvalidReason::InvalidPublicKeyRef);

    let KeyReference::X509Certificate(leaf_der) = &key.reference else {
        return Err(invalid_key());
    };
    let KeyAssurance::X509Chain(path) = &key.assurance else {
        return Err(invalid_key());
    };
    if path.is_empty()
        || path.len() > MAX_X509_CHAIN_CERTIFICATES
        || path.first().map(Vec::as_slice) != Some(leaf_der.as_slice())
    {
        return Err(invalid_key());
    }

    if !certificate_identifies_issuer(&envelope.issuer_identifier, leaf_der)? {
        return Err(CredentialError::Signature(
            CredentialSignatureReason::VerificationMethodMismatch,
        ));
    }

    // Envelope validation already requires an X.509-referenced key to equal
    // the certificate's public key, so the key bytes come from the certificate.
    let public_key = public_key_bytes(key).map_err(|_| invalid_key())?;

    Ok(X509IssuerKey {
        certification_path: path.clone(),
        public_key,
    })
}

/// Report whether a DER certificate is the X.509 subject named by `issuer`.
///
/// A non-X.509 issuer reference never matches. Certificate evidence for one
/// party is never accepted as evidence for another.
pub(crate) fn certificate_identifies_issuer(
    issuer: &IssuerIdentifier,
    certificate_der: &[u8],
) -> Result<bool, CredentialError> {
    Ok(match issuer {
        IssuerIdentifier::X509Subject(X509SubjectReference::CertificateSha256(expected)) => {
            sha2_256_digest(certificate_der).as_bytes() == expected
        }
        IssuerIdentifier::X509Subject(X509SubjectReference::IssuerAndSerial {
            issuer_name_der,
            serial_number,
        }) => {
            let parsed = parse_cert_der(certificate_der).map_err(|source| {
                CredentialError::from_component(
                    source,
                    CredentialError::InvalidInput(CredentialInvalidReason::InvalidPublicKeyRef),
                )
            })?;
            parsed.issuer_der == *issuer_name_der && parsed.serial == *serial_number
        }
        IssuerIdentifier::X509Subject(X509SubjectReference::ValidatedCertificateDer(expected)) => {
            certificate_der == expected.as_slice()
        }
        _ => false,
    })
}

#[cfg(test)]
#[path = "bind_x509_issuer_tests.rs"]
mod tests;
