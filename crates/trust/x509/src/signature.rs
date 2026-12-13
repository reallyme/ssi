// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use asn1_rs::Oid;
use oid_registry::{
    OID_PKCS1_SHA256WITHRSA, OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384,
    OID_SIG_ECDSA_WITH_SHA512,
};
use reallyme_crypto::{
    core::CryptoError,
    ecdsa_explicit::{self, EcdsaEncoding, EcdsaHash, EcdsaInput},
    rsa::{verify_rsa_pkcs1v15, RsaHash, RsaPublicKeyDerEncoding},
};
use x509_parser::{certificate::X509Certificate as ParsedCertificate, prelude::FromDer};

use crate::{
    X509Chain, X509Error, X509ResourceLimit, X509SignatureFailure, MAX_X509_CERTIFICATE_DER_BYTES,
    MAX_X509_CHAIN_CERTIFICATES,
};

mod algorithm_identifier;
mod path_constraints;

use algorithm_identifier::{require_named_ec_key, validate_signature_algorithm_identifiers};
use path_constraints::{reject_unprocessed_path_constraints, require_issuer_authority};

fn ecdsa_hash(oid: &Oid<'_>) -> Option<EcdsaHash> {
    if oid == &OID_SIG_ECDSA_WITH_SHA256 {
        Some(EcdsaHash::Sha256)
    } else if oid == &OID_SIG_ECDSA_WITH_SHA384 {
        Some(EcdsaHash::Sha384)
    } else if oid == &OID_SIG_ECDSA_WITH_SHA512 {
        Some(EcdsaHash::Sha512)
    } else {
        None
    }
}

/// Stateless verifier for supported certificate-chain signature algorithms.
pub struct PureRustSignatureVerifier;

impl PureRustSignatureVerifier {
    /// Creates the stateless portable verifier.
    pub const fn new() -> Self {
        Self
    }

    /// Verifies every certificate signature and supported path constraint.
    pub fn verify_chain(&self, chain: &X509Chain) -> Result<(), X509Error> {
        verify_chain_signatures_pure_rust(chain)
    }
}

impl Default for PureRustSignatureVerifier {
    fn default() -> Self {
        Self::new()
    }
}

/// Verifies every child-to-issuer signature in a leaf-first chain.
///
/// This is the portable (WASM and mobile) certificate lane. Beyond each
/// signature it enforces, for every certificate in the chain:
///
/// - RFC 5280 Section 4.1.1.2 equality of `tbsCertificate.signature` and
///   `signatureAlgorithm`, compared as exact DER.
/// - RFC 5758 Section 3.2 absence of ECDSA signature algorithm parameters.
/// - Fail-closed rejection of NameConstraints, PolicyConstraints, and
///   InhibitAnyPolicy, which this lane does not process.
///
/// Supports RSA PKCS#1 v1.5 with SHA-256 and ECDSA with the issuer's named
/// P-256, P-384, or P-521 curve with SHA-256, SHA-384, or SHA-512. The issuer
/// SPKI selects the curve independently of the signature's hash identifier.
///
/// Issuer continuity compares the exact DER Name encodings.
pub fn verify_chain_signatures_pure_rust(chain: &X509Chain) -> Result<(), X509Error> {
    if chain.certs.len() > MAX_X509_CHAIN_CERTIFICATES {
        return Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateChainTooLong,
        ));
    }

    if chain.certs.len() < 2 {
        return Err(X509Error::SignatureFailed(
            X509SignatureFailure::ChainTooShort,
        ));
    }

    let mut parsed = Vec::with_capacity(chain.certs.len());
    for certificate in &chain.certs {
        let parsed_certificate = parse_certificate(certificate.der.as_slice())?;
        reject_unprocessed_path_constraints(&parsed_certificate)?;
        validate_signature_algorithm_identifiers(
            certificate.der.as_slice(),
            &parsed_certificate.signature_algorithm.algorithm,
        )?;
        parsed.push(parsed_certificate);
    }

    for (child, issuer) in parsed.iter().zip(parsed.iter().skip(1)) {
        if child.issuer().as_raw() != issuer.subject().as_raw() {
            return Err(X509Error::SignatureFailed(
                X509SignatureFailure::ChainIssuerMismatch,
            ));
        }
        verify_child_signed_by_issuer(child, issuer)?;
        require_issuer_authority(issuer)?;
    }

    let anchor = parsed.last().ok_or(X509Error::SignatureFailed(
        X509SignatureFailure::ChainTooShort,
    ))?;
    if anchor.subject().as_raw() != anchor.issuer().as_raw() {
        return Err(X509Error::SignatureFailed(
            X509SignatureFailure::ChainIssuerMismatch,
        ));
    }
    verify_child_signed_by_issuer(anchor, anchor)
}

fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate<'_>, X509Error> {
    if der.len() > MAX_X509_CERTIFICATE_DER_BYTES {
        return Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateDerTooLarge,
        ));
    }
    let (remaining, certificate) = ParsedCertificate::from_der(der)
        .map_err(|_| X509Error::SignatureFailed(X509SignatureFailure::BackendFailure))?;
    if !remaining.is_empty() {
        return Err(X509Error::SignatureFailed(
            X509SignatureFailure::BackendFailure,
        ));
    }
    Ok(certificate)
}

fn verify_child_signed_by_issuer(
    child: &ParsedCertificate<'_>,
    issuer: &ParsedCertificate<'_>,
) -> Result<(), X509Error> {
    let issuer_spki = issuer.public_key();
    let tbs = child.tbs_certificate.as_ref();
    let signature = child.signature_value.data.as_ref();
    let oid = &child.signature_algorithm.algorithm;

    if oid == &OID_PKCS1_SHA256WITHRSA {
        return verify_rsa_pkcs1v15(
            issuer_spki.raw,
            RsaPublicKeyDerEncoding::Spki,
            RsaHash::Sha256,
            tbs,
            signature,
        )
        .map_err(|error| {
            X509Error::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    error.reason(),
                    (X509Error::SignatureFailed(X509SignatureFailure::InvalidSignature)).into(),
                ),
            )
        });
    }

    let hash = ecdsa_hash(oid).ok_or(X509Error::SignatureFailed(
        X509SignatureFailure::UnsupportedAlgorithm,
    ))?;
    let curve = require_named_ec_key(issuer_spki.raw)?;
    if issuer_spki.subject_public_key.unused_bits != 0 {
        return Err(X509Error::SignatureFailed(
            X509SignatureFailure::BackendFailure,
        ));
    }
    if child.signature_value.unused_bits != 0 {
        return Err(X509Error::SignatureFailed(
            X509SignatureFailure::InvalidSignature,
        ));
    }

    // The shared primitive hashes the exact received TBS DER once, performs
    // ECDSA truncation for the independently selected curve, and accepts both
    // high-S and low-S X.509 signatures. No certificate re-encoding is involved.
    let issuer_sec1 = issuer_spki.subject_public_key.data.as_ref();
    ecdsa_explicit::verify(
        curve,
        issuer_sec1,
        EcdsaInput::Message { hash, bytes: tbs },
        signature,
        EcdsaEncoding::Der,
    )
    .map_err(|error| {
        let reason = if error == CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM
            || error == CryptoError::PROVIDER_UNSUPPORTED_BACKEND
        {
            X509SignatureFailure::UnsupportedAlgorithm
        } else if error == CryptoError::PRIMITIVE_INVALID_KEY
            || error == CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY
        {
            X509SignatureFailure::BackendFailure
        } else {
            X509SignatureFailure::InvalidSignature
        };
        X509Error::from_component(error, X509Error::SignatureFailed(reason))
    })
}
