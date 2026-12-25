// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signer-bound XMLSec verification for the ETSI trusted-list profile.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{XmlSecError, XmlSecPolicyViolationReason};

mod profile;
mod validate_trusted_roots;

pub use validate_trusted_roots::{
    MAX_TSL_XMLSEC_TRUSTED_ROOTS, MAX_TSL_XMLSEC_TRUSTED_ROOT_DER_BYTES,
};

include!("generated/verify_models_api.rs");

impl core::fmt::Debug for VerifiedXmlSignature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VerifiedXmlSignature")
            .field("signer_certificate_der", &"<redacted>")
            .field("key_info_certificates_der", &"<redacted>")
            .finish()
    }
}

include!("generated/verify_methods_api.rs");

impl VerifiedXmlSignature {
    fn signer_certificate_der_impl(&self) -> &[u8] {
        &self.signer_certificate_der
    }

    fn key_info_certificates_der_impl(&self) -> &[Vec<u8>] {
        &self.key_info_certificates_der
    }

    const fn signature_algorithm_impl(&self) -> TslXmlSignatureAlgorithm {
        self.signature_algorithm
    }
}

include!("generated/verify_operations_api.rs");

fn verify_tsl_xmldsig_xmlsec_impl(
    xml: &str,
    trusted_roots_der: &[&[u8]],
    verification_time: time::OffsetDateTime,
) -> Result<VerifiedXmlSignature, XmlSecError> {
    verify_with_trust_policy(xml, trusted_roots_der, verification_time, false)
}

fn verify_tsl_xmldsig_xmlsec_with_exact_signers_impl(
    xml: &str,
    trusted_roots_der: &[&[u8]],
    verification_time: time::OffsetDateTime,
    expected_signers_der: &[&[u8]],
) -> Result<VerifiedXmlSignature, XmlSecError> {
    validate_trusted_roots::validate_trusted_roots(trusted_roots_der)?;
    if expected_signers_der.is_empty() {
        return Err(XmlSecError::PolicyViolation(
            XmlSecPolicyViolationReason::SignerBindingMismatch,
        ));
    }
    let verified = verify_with_trust_policy(xml, trusted_roots_der, verification_time, true)?;
    if !expected_signers_der
        .iter()
        .any(|expected| *expected == verified.signer_certificate_der())
    {
        return Err(XmlSecError::PolicyViolation(
            XmlSecPolicyViolationReason::SignerBindingMismatch,
        ));
    }
    Ok(verified)
}

fn verify_with_trust_policy(
    xml: &str,
    trusted_roots_der: &[&[u8]],
    verification_time: time::OffsetDateTime,
    allow_trusted_leaf: bool,
) -> Result<VerifiedXmlSignature, XmlSecError> {
    validate_trusted_roots::validate_trusted_roots(trusted_roots_der)?;
    let mut signature_profile = profile::enforce_signature_profile(xml)?;
    let signer_certificate_der = profile::verify_xmlsec_backend(
        xml,
        trusted_roots_der,
        verification_time.unix_timestamp(),
        allow_trusted_leaf,
    )?;
    if !signature_profile
        .key_info_certificates_der
        .iter()
        .any(|certificate| certificate == &signer_certificate_der)
    {
        return Err(XmlSecError::PolicyViolation(
            XmlSecPolicyViolationReason::SignerBindingMismatch,
        ));
    }
    profile::verify_signing_certificate_v2(&signature_profile, &signer_certificate_der)?;

    Ok(VerifiedXmlSignature {
        signer_certificate_der,
        key_info_certificates_der: core::mem::take(
            &mut signature_profile.key_info_certificates_der,
        ),
        signature_algorithm: signature_profile.signature_algorithm.ok_or(
            XmlSecError::PolicyViolation(XmlSecPolicyViolationReason::UnsupportedAlgorithm),
        )?,
    })
}
