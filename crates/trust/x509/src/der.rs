// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded DER projections for consumers that must not own an X.509 parser.

use reallyme_ssi_proto::GuardedBytes;
use x509_parser::prelude::FromDer;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{X509Error, X509ResourceLimit, MAX_X509_CERTIFICATE_DER_BYTES};

const MAX_DER_COMPONENT_BYTES: usize = 16 * 1024;

/// Public-key algorithm identified by a DER SubjectPublicKeyInfo value.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum SubjectPublicKeyAlgorithm {
    /// Ed25519 public key.
    Ed25519,
    /// X25519 public key.
    X25519,
    /// NIST P-256 public key.
    P256,
    /// NIST P-384 public key.
    P384,
    /// NIST P-521 public key.
    P521,
    /// secp256k1 public key.
    Secp256k1,
    /// ML-DSA-44 public key.
    MlDsa44,
    /// ML-DSA-65 public key.
    MlDsa65,
    /// ML-DSA-87 public key.
    MlDsa87,
    /// ML-KEM-768 encapsulation key.
    MlKem768,
    /// ML-KEM-1024 encapsulation key.
    MlKem1024,
    /// Algorithm outside the supported closed set.
    Unsupported,
}

/// Bounded projection of a DER SubjectPublicKeyInfo value.
#[derive(Debug, Clone, Eq, PartialEq, Zeroize)]
pub struct SubjectPublicKeyInfo {
    /// Algorithm identified by the SubjectPublicKeyInfo parameters.
    #[zeroize(skip)]
    pub algorithm: SubjectPublicKeyAlgorithm,
    /// Encoded subject public key bytes.
    pub public_key: GuardedBytes,
}

// Every identifying allocation belongs to GuardedBytes. Field transfer retains
// that guard, so this standards projection needs no independent Drop routine.
impl ZeroizeOnDrop for SubjectPublicKeyInfo {}

/// Returns whether `value` is exactly one valid DER-encoded X.509 Name.
#[must_use]
pub fn validate_x509_name_der(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_DER_COMPONENT_BYTES {
        return false;
    }
    x509_parser::x509::X509Name::from_der(value).is_ok_and(|(remaining, _)| remaining.is_empty())
}

/// Returns whether `value` is exactly one supported DER certificate within
/// [`MAX_X509_CERTIFICATE_DER_BYTES`].
#[must_use]
pub fn validate_certificate_der(value: &[u8]) -> bool {
    parse_certificate(value).is_ok()
}

/// Parses one bounded DER SubjectPublicKeyInfo value.
pub fn parse_subject_public_key_info_der(value: &[u8]) -> Result<SubjectPublicKeyInfo, X509Error> {
    if value.is_empty() || value.len() > MAX_DER_COMPONENT_BYTES {
        return Err(X509Error::InvalidDer);
    }
    let (remaining, value) = x509_parser::x509::SubjectPublicKeyInfo::from_der(value)
        .map_err(|_| X509Error::InvalidDer)?;
    if !remaining.is_empty() {
        return Err(X509Error::InvalidDer);
    }
    project_subject_public_key_info(&value)
}

/// Extracts and parses the certificate SubjectPublicKeyInfo.
///
/// Certificate input uses [`MAX_X509_CERTIFICATE_DER_BYTES`], independently
/// of the smaller standalone SPKI and Name bounds. Oversized certificates
/// return [`X509ResourceLimit::CertificateDerTooLarge`].
pub fn certificate_subject_public_key_info(
    value: &[u8],
) -> Result<SubjectPublicKeyInfo, X509Error> {
    let certificate = parse_certificate(value)?;
    project_subject_public_key_info(certificate.public_key())
}

fn parse_certificate(
    value: &[u8],
) -> Result<x509_parser::certificate::X509Certificate<'_>, X509Error> {
    // Whole certificates share the trust stack's certificate bound. Names
    // and standalone SPKI values retain their smaller component bound.
    if value.len() > MAX_X509_CERTIFICATE_DER_BYTES {
        return Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateDerTooLarge,
        ));
    }
    if value.is_empty() {
        return Err(X509Error::InvalidDer);
    }
    let (remaining, certificate) = x509_parser::certificate::X509Certificate::from_der(value)
        .map_err(|_| X509Error::InvalidDer)?;
    if !remaining.is_empty() {
        return Err(X509Error::InvalidDer);
    }
    Ok(certificate)
}

fn project_subject_public_key_info(
    value: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
) -> Result<SubjectPublicKeyInfo, X509Error> {
    // SEC1 and the supported fixed-byte public-key formats require octet
    // alignment. Discarding unused-bit metadata could change the actual key.
    if value.subject_public_key.unused_bits != 0 {
        return Err(X509Error::InvalidDer);
    }
    // Compare borrowed DER identifiers. Rendering even an unsupported OID to
    // text would create an unnecessary unprotected certificate-data buffer.
    let algorithm_oid = &value.algorithm.algorithm;
    let parameter_oid = value
        .algorithm
        .parameters
        .as_ref()
        .filter(|parameter| {
            parameter.header.class() == asn1_rs::Class::Universal
                && parameter.header.tag() == asn1_rs::Tag::Oid
                && !parameter.header.is_constructed()
        })
        .and_then(|parameter| parameter.as_oid().ok());
    let algorithm = if algorithm_oid == &asn1_rs::oid!(1.2.840 .10045 .2 .1) {
        match parameter_oid {
            Some(curve) if curve == asn1_rs::oid!(1.2.840 .10045 .3 .1 .7) => {
                SubjectPublicKeyAlgorithm::P256
            }
            Some(curve) if curve == asn1_rs::oid!(1.3.132 .0 .34) => {
                SubjectPublicKeyAlgorithm::P384
            }
            Some(curve) if curve == asn1_rs::oid!(1.3.132 .0 .35) => {
                SubjectPublicKeyAlgorithm::P521
            }
            Some(curve) if curve == asn1_rs::oid!(1.3.132 .0 .10) => {
                SubjectPublicKeyAlgorithm::Secp256k1
            }
            _ => SubjectPublicKeyAlgorithm::Unsupported,
        }
    } else {
        match algorithm_oid {
            oid if oid == &asn1_rs::oid!(1.3.101 .112) => SubjectPublicKeyAlgorithm::Ed25519,
            oid if oid == &asn1_rs::oid!(1.3.101 .110) => SubjectPublicKeyAlgorithm::X25519,
            oid if oid == &asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .3 .17) => {
                SubjectPublicKeyAlgorithm::MlDsa44
            }
            oid if oid == &asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .3 .18) => {
                SubjectPublicKeyAlgorithm::MlDsa65
            }
            oid if oid == &asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .3 .19) => {
                SubjectPublicKeyAlgorithm::MlDsa87
            }
            oid if oid == &asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .4 .2) => {
                SubjectPublicKeyAlgorithm::MlKem768
            }
            oid if oid == &asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .4 .3) => {
                SubjectPublicKeyAlgorithm::MlKem1024
            }
            _ => SubjectPublicKeyAlgorithm::Unsupported,
        }
    };
    Ok(SubjectPublicKeyInfo {
        algorithm,
        public_key: value.subject_public_key.data.to_vec().into(),
    })
}
