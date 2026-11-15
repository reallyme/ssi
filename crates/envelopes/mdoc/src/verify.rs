// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::cbor::decode_device_response_cbor;
use crate::device_auth::{validate_device_auth, DeviceAuthenticationValidationInput};
use crate::issue::is_supported_digest_algorithm;
use crate::present::DEVICE_RESPONSE_STATUS_OK;
use crate::validate_presented_device_key_authorizations::validate_presented_device_key_authorizations;
use crate::validity::validate_validity_window;
use crate::verify_issuer_items::verify_value_digests;
use crate::{
    validate_issuer_auth, IssuerNameSpaces, MdocCertificatePathValidation, MdocDeviceResponse,
    MdocEnvelopeError, MdocInvalidInputReason, MdocIssuerSignedDocument, MobileSecurityObject,
    MAX_MDOC_DEVICE_RESPONSE_DOCUMENTS,
};
use reallyme_cose::Algorithm;
use zeroize::Zeroize;

/// Result of successful issuer-signed mdoc verification.
#[derive(Eq, PartialEq)]
pub struct VerifiedMdoc {
    /// Verified mdoc document type.
    doc_type: String,
    /// MobileSecurityObject recovered from issuerAuth.
    mobile_security_object: MobileSecurityObject,
    /// Disclosed issuer namespaces, when present.
    namespaces: Option<IssuerNameSpaces>,
    signed_mso_cbor: zeroize::Zeroizing<Vec<u8>>,
    profile: crate::MdocValidationProfile,
}

impl VerifiedMdoc {
    /// Exact authenticated tagged MSO payload, including unknown draft members.
    pub fn signed_mso_cbor(&self) -> &[u8] {
        &self.signed_mso_cbor
    }

    /// Edition policy used to interpret this authenticated receipt.
    pub fn validation_profile(&self) -> crate::MdocValidationProfile {
        self.profile
    }

    /// Borrow the authenticated mdoc document type.
    #[must_use]
    pub fn doc_type(&self) -> &str {
        &self.doc_type
    }

    /// Borrow the authenticated MobileSecurityObject.
    #[must_use]
    pub const fn mobile_security_object(&self) -> &MobileSecurityObject {
        &self.mobile_security_object
    }

    /// Borrow the authenticated disclosed issuer namespaces.
    #[must_use]
    pub const fn namespaces(&self) -> Option<&IssuerNameSpaces> {
        self.namespaces.as_ref()
    }
}

impl Drop for VerifiedMdoc {
    fn drop(&mut self) {
        self.doc_type.zeroize();
        if let Some(namespaces) = &mut self.namespaces {
            while let Some((mut namespace, mut items)) = namespaces.pop_first() {
                namespace.zeroize();
                items.zeroize();
            }
        }
    }
}

/// Result of successful ISO 18013-5 DeviceResponse verification.
#[derive(Eq, PartialEq)]
pub struct VerifiedMdocDeviceResponse {
    /// Decoded DeviceResponse model.
    device_response: MdocDeviceResponse,
    /// Verified issuer-signed documents in DeviceResponse order.
    verified_documents: Vec<VerifiedMdoc>,
}

impl VerifiedMdocDeviceResponse {
    /// Borrow the decoded response whose issuer and device authentication was verified.
    #[must_use]
    pub const fn device_response(&self) -> &MdocDeviceResponse {
        &self.device_response
    }

    /// Borrow verified documents in response order.
    #[must_use]
    pub fn verified_documents(&self) -> &[VerifiedMdoc] {
        &self.verified_documents
    }
}

/// Verify an issuer-signed mdoc.
pub fn verify_mdoc(
    document: &MdocIssuerSignedDocument,
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    verify_issuer_signed_mdoc(document, issuer_public_key_resolver, now_unix)
}

/// Verify issuerAuth, issuer-signed item digests, and the authenticated MSO
/// validity interval at the caller-supplied time.
pub fn verify_issuer_signed_mdoc(
    document: &MdocIssuerSignedDocument,
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let verified = authenticate_issuer_signed_mdoc(document, issuer_public_key_resolver)?;
    validate_mso_time(&verified.mobile_security_object, now_unix)?;
    Ok(verified)
}

fn authenticate_issuer_signed_mdoc(
    document: &MdocIssuerSignedDocument,
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let mso_cbor = validate_issuer_auth(
        document.issuer_signed.issuer_auth.as_slice(),
        issuer_public_key_resolver,
    )?;
    verified_mdoc_from_mso_cbor(document, &mso_cbor)
}

/// Verify an issuer-signed mdoc through its RFC 9360 `x5chain` certificate path.
///
/// The resolver owns path, profile, revocation, and trust-anchor validation. It
/// evaluates the document signer at the authenticated MSO signing time and
/// returns the IACA window, which is checked at `now_unix`. This permits use
/// after legitimate signer expiry without accepting an expired trust anchor.
/// Revocation remains essential because an MSO time is not proof of issuance.
pub fn verify_issuer_signed_mdoc_with_x5chain(
    document: &MdocIssuerSignedDocument,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let authenticated = authenticate_issuer_signed_mdoc_with_x5chain(
        document,
        certificate_path_resolver,
        crate::MdocValidationProfile::default(),
    )?;
    validate_mso_time(&authenticated.verified.mobile_security_object, now_unix)?;
    validate_iaca_time(&authenticated, now_unix)?;
    Ok(authenticated.verified)
}

struct AuthenticatedX5ChainMdoc {
    verified: VerifiedMdoc,
    iaca_window: zeroize::Zeroizing<[u64; 2]>,
}

fn authenticate_issuer_signed_mdoc_with_x5chain(
    document: &MdocIssuerSignedDocument,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    profile: crate::MdocValidationProfile,
) -> Result<AuthenticatedX5ChainMdoc, MdocEnvelopeError> {
    let verified = crate::validate_x5chain_issuer_auth_with_profile(
        document.issuer_signed.issuer_auth.as_slice(),
        profile,
        certificate_path_resolver,
    )?;
    let result = verified_mdoc_from_mso_cbor_with_profile(document, &verified.payload, profile)?;
    let signed = &result.mobile_security_object.validity_info.signed;
    if *signed < verified.certificate_not_before_unix
        || *signed > verified.certificate_not_after_unix
    {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    Ok(AuthenticatedX5ChainMdoc {
        verified: result,
        iaca_window: zeroize::Zeroizing::new([
            verified.iaca_not_before_unix,
            verified.iaca_not_after_unix,
        ]),
    })
}

/// Verify a newly issued mdoc receipt, including its authenticated validity
/// window, through an RFC 9360 `x5chain` trust resolver.
///
/// This is intentionally separate from presentation verification: issuance
/// receipts do not contain DeviceAuthentication, while the issuer signature,
/// item digests, trust path, document type, and current validity remain
/// mandatory before wallet import.
pub fn verify_issuer_signed_mdoc_receipt_with_x5chain(
    document: &MdocIssuerSignedDocument,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let authenticated = authenticate_issuer_signed_mdoc_with_x5chain(
        document,
        certificate_path_resolver,
        crate::MdocValidationProfile::default(),
    )?;
    validate_mso_time(&authenticated.verified.mobile_security_object, now_unix)?;
    validate_iaca_time(&authenticated, now_unix)?;
    Ok(authenticated.verified)
}

fn verified_mdoc_from_mso_cbor(
    document: &MdocIssuerSignedDocument,
    mso_cbor: &[u8],
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    verified_mdoc_from_mso_cbor_with_profile(
        document,
        mso_cbor,
        crate::MdocValidationProfile::default(),
    )
}

fn verified_mdoc_from_mso_cbor_with_profile(
    document: &MdocIssuerSignedDocument,
    mso_cbor: &[u8],
    profile: crate::MdocValidationProfile,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let mobile_security_object = crate::cbor::decode_mso_cbor_with_profile(mso_cbor, profile)?;
    if !profile.accepts_version(&mobile_security_object.version) {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::UnsupportedMsoVersion,
        ));
    }
    if !is_supported_digest_algorithm(mobile_security_object.digest_algorithm.as_str()) {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::UnsupportedDigestAlgorithm,
        ));
    }
    // issuerAuth authenticates these timestamps, but authenticity alone does
    // not make an impossible or zero-length validity window acceptable.
    validate_validity_window(&mobile_security_object.validity_info)?;

    if mobile_security_object.doc_type != document.doc_type {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::DocTypeMismatch,
        ));
    }

    if let Some(namespaces) = &document.issuer_signed.name_spaces {
        verify_value_digests(
            namespaces,
            &mobile_security_object.value_digests,
            mobile_security_object.digest_algorithm.as_str(),
            profile,
        )?;
    }

    Ok(VerifiedMdoc {
        doc_type: document.doc_type.clone(),
        mobile_security_object,
        namespaces: document.issuer_signed.name_spaces.clone(),
        signed_mso_cbor: zeroize::Zeroizing::new(mso_cbor.to_vec()),
        profile,
    })
}

/// Verify an ISO 18013-5 DeviceResponse and each contained DeviceAuth.
///
/// OpenID4VP 1.0 Appendix B.2.6 requires the mdoc DeviceAuthentication
/// structure to bind the presentation to the transaction-specific
/// SessionTranscript. Verification therefore never degrades to issuerAuth-only
/// acceptance: every document must carry a DeviceSignature made by the device
/// key authenticated in its MobileSecurityObject. The caller must also supply
/// the trusted evaluation time used for authenticated MSO validity checks.
pub fn verify_mdoc_device_response<F>(
    device_response_cbor: &[u8],
    issuer_public_key_resolver: F,
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError>
where
    F: Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
{
    verify_mdoc_device_response_with(
        device_response_cbor,
        |document| authenticate_issuer_signed_mdoc(document, &issuer_public_key_resolver),
        expected_session_transcript_cbor,
        now_unix,
        crate::MdocValidationProfile::default(),
    )
}

/// Verify an ISO 18013-5 DeviceResponse whose issuerAuth uses RFC 9360 `x5chain`.
///
/// This is the OpenID4VP/HAIP verification lane. The injected resolver owns the
/// deployment's X.509 trust decision and receives the authenticated MSO signing
/// time for document-signer validation. `now_unix` independently controls mdoc
/// and IACA validity at presentation. Revocation must account for compromised
/// signer keys because an MSO timestamp is not external proof of issuance.
pub fn verify_mdoc_device_response_with_x5chain<F>(
    device_response_cbor: &[u8],
    certificate_path_resolver: F,
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError>
where
    F: Fn(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
{
    verify_mdoc_device_response_with(
        device_response_cbor,
        |document| {
            let authenticated = authenticate_issuer_signed_mdoc_with_x5chain(
                document,
                &certificate_path_resolver,
                crate::MdocValidationProfile::default(),
            )?;
            validate_iaca_time(&authenticated, now_unix)?;
            Ok(authenticated.verified)
        },
        expected_session_transcript_cbor,
        now_unix,
        crate::MdocValidationProfile::default(),
    )
}

fn validate_iaca_time(
    authenticated: &AuthenticatedX5ChainMdoc,
    now_unix: u64,
) -> Result<(), MdocEnvelopeError> {
    let [not_before, not_after] = &*authenticated.iaca_window;
    if now_unix < *not_before || now_unix > *not_after {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    Ok(())
}

fn verify_mdoc_device_response_with(
    device_response_cbor: &[u8],
    issuer_auth_verifier: impl Fn(&MdocIssuerSignedDocument) -> Result<VerifiedMdoc, MdocEnvelopeError>,
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
    profile: crate::MdocValidationProfile,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError> {
    let device_response = decode_device_response_cbor(device_response_cbor)?;
    validate_device_response_header(&device_response, profile)?;

    let mut verified_documents = Vec::new();
    for document in &device_response.documents {
        if document.doc_type.trim().is_empty() {
            return Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::EmptyDocType,
            ));
        }
        if document.doc_type != document.issuer_signed.doc_type {
            return Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::DocTypeMismatch,
            ));
        }

        let verified = issuer_auth_verifier(&document.issuer_signed)?;
        validate_mso_time(&verified.mobile_security_object, now_unix)?;
        // ISO/IEC 18013-5 §9.1.3.5 holder authentication is independent of
        // issuerAuth. The MSO-authenticated device key and the caller's exact
        // SessionTranscript are both required to prevent replay of a captured
        // DeviceResponse (CVE-2026-77456).
        validate_device_auth(&DeviceAuthenticationValidationInput {
            device_auth: document.device_signed.device_auth.as_slice(),
            device_key_cose_key_cbor: verified
                .mobile_security_object
                .device_key_info
                .device_key_cose_key_cbor
                .as_slice(),
            expected_session_transcript_cbor,
            doc_type: document.doc_type.as_str(),
            device_name_spaces_cbor: document.device_signed.name_spaces_cbor.as_slice(),
        })?;
        validate_presented_device_key_authorizations(
            verified
                .mobile_security_object
                .device_key_info
                .key_authorizations
                .as_ref(),
            document.device_signed.name_spaces_cbor.as_slice(),
        )?;
        verified_documents.push(verified);
    }

    Ok(VerifiedMdocDeviceResponse {
        device_response,
        verified_documents,
    })
}

fn validate_device_response_header(
    device_response: &MdocDeviceResponse,
    profile: crate::MdocValidationProfile,
) -> Result<(), MdocEnvelopeError> {
    if !profile.accepts_version(&device_response.version) {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::UnsupportedDeviceResponseVersion,
        ));
    }
    if device_response.status != DEVICE_RESPONSE_STATUS_OK {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::InvalidDeviceResponseStatus,
        ));
    }
    if device_response.documents.is_empty() {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::MalformedDeviceResponse,
        ));
    }
    if device_response.documents.len() > MAX_MDOC_DEVICE_RESPONSE_DOCUMENTS {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::TooManyDocuments,
        ));
    }

    Ok(())
}

fn validate_mso_time(
    mobile_security_object: &MobileSecurityObject,
    now_unix: u64,
) -> Result<(), MdocEnvelopeError> {
    if now_unix < mobile_security_object.validity_info.valid_from
        || now_unix >= mobile_security_object.validity_info.valid_until
    {
        return Err(MdocEnvelopeError::Expired);
    }

    Ok(())
}

/// Verify issuer authentication, exact received item digests and time under an explicit edition policy.
pub fn verify_issuer_signed_mdoc_with_profile(
    document: &MdocIssuerSignedDocument,
    profile: crate::MdocValidationProfile,
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let payload = validate_issuer_auth(
        &document.issuer_signed.issuer_auth,
        issuer_public_key_resolver,
    )?;
    let verified = verified_mdoc_from_mso_cbor_with_profile(document, &payload, profile)?;
    validate_mso_time(&verified.mobile_security_object, now_unix)?;
    Ok(verified)
}

/// Verify an issuer-signed receipt through x5chain using an explicit edition policy.
/// The path resolver and IACA/MSO time checks have the same responsibilities as the 2021 API.
pub fn verify_issuer_signed_mdoc_with_x5chain_and_profile(
    document: &MdocIssuerSignedDocument,
    profile: crate::MdocValidationProfile,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let authenticated =
        authenticate_issuer_signed_mdoc_with_x5chain(document, certificate_path_resolver, profile)?;
    validate_mso_time(&authenticated.verified.mobile_security_object, now_unix)?;
    validate_iaca_time(&authenticated, now_unix)?;
    Ok(authenticated.verified)
}

#[path = "verify_response_profile.rs"]
mod response_profile;
pub use response_profile::{
    verify_mdoc_device_response_with_profile, verify_mdoc_device_response_with_x5chain_and_profile,
};
