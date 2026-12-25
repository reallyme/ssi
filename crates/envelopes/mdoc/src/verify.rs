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
    validate_issuer_auth, IssuerNameSpaces, MdocCertificatePathValidation, MdocDeviceDocument,
    MdocDeviceResponse, MdocEnvelopeError, MdocInvalidInputReason, MdocIssuerSignedDocument,
    MobileSecurityObject, ValidityInfo, MAX_MDOC_DEVICE_RESPONSE_DOCUMENTS,
};
use reallyme_cose::Algorithm;
use zeroize::Zeroize;

include!("verify/verify_device_document.rs");
#[path = "verify/verify_issuer_policy.rs"]
mod issuer_policy;
pub use issuer_policy::verify_issuer_signed_mdoc_with_x5chain_policy;
#[path = "verify/verify_ml_dsa_response.rs"]
mod ml_dsa_response;
pub use ml_dsa_response::{
    verify_issuer_signed_mdoc_with_ml_dsa, verify_mdoc_device_response_with_ml_dsa,
    verify_mdoc_device_response_with_ml_dsa_87,
};

#[cfg(kani)]
#[path = "verify/proof_tests.rs"]
mod proof_tests;

include!("generated/verify_models_api.rs");

include!("generated/verify_methods_api.rs");

impl VerifiedMdoc {
    fn signed_mso_cbor_impl(&self) -> &[u8] {
        &self.signed_mso_cbor
    }

    fn validation_profile_impl(&self) -> crate::MdocValidationProfile {
        self.profile
    }

    fn doc_type_impl(&self) -> &str {
        &self.doc_type
    }

    const fn mobile_security_object_impl(&self) -> &MobileSecurityObject {
        &self.mobile_security_object
    }

    const fn namespaces_impl(&self) -> Option<&IssuerNameSpaces> {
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

include!("generated/verify_result_api.rs");

impl VerifiedMdocDeviceResponse {
    const fn device_response_impl(&self) -> &MdocDeviceResponse {
        &self.device_response
    }

    fn verified_documents_impl(&self) -> &[VerifiedMdoc] {
        &self.verified_documents
    }
}

include!("generated/verify_providers_api.rs");

fn verify_mdoc_impl(
    document: &MdocIssuerSignedDocument,
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    verify_issuer_signed_mdoc(document, issuer_public_key_resolver, now_unix)
}

fn verify_issuer_signed_mdoc_impl(
    document: &MdocIssuerSignedDocument,
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let verified = authenticate_issuer_signed_mdoc(document, issuer_public_key_resolver)?;
    validate_mso_time(&verified.mobile_security_object.validity_info, now_unix)?;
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

fn verify_issuer_signed_mdoc_with_x5chain_impl(
    document: &MdocIssuerSignedDocument,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let authenticated = authenticate_issuer_signed_mdoc_with_x5chain(
        document,
        certificate_path_resolver,
        crate::MdocValidationProfile::default(),
    )?;
    validate_mso_time(
        &authenticated.verified.mobile_security_object.validity_info,
        now_unix,
    )?;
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

fn verify_issuer_signed_mdoc_receipt_with_x5chain_impl(
    document: &MdocIssuerSignedDocument,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let authenticated = authenticate_issuer_signed_mdoc_with_x5chain(
        document,
        certificate_path_resolver,
        crate::MdocValidationProfile::default(),
    )?;
    validate_mso_time(
        &authenticated.verified.mobile_security_object.validity_info,
        now_unix,
    )?;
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

fn verify_mdoc_device_response_impl<F>(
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

fn verify_mdoc_device_response_with_x5chain_impl<F>(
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
        let verified = verify_device_document(
            document,
            &issuer_auth_verifier,
            expected_session_transcript_cbor,
            now_unix,
            |input| validate_device_auth(input).map(|_| ()),
            validate_presented_device_key_authorizations,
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

fn validate_mso_time(validity: &ValidityInfo, now_unix: u64) -> Result<(), MdocEnvelopeError> {
    if now_unix < validity.valid_from || now_unix >= validity.valid_until {
        return Err(MdocEnvelopeError::Expired);
    }

    Ok(())
}

fn verify_issuer_signed_mdoc_with_profile_impl(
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
    validate_mso_time(&verified.mobile_security_object.validity_info, now_unix)?;
    Ok(verified)
}

fn verify_issuer_signed_mdoc_with_x5chain_and_profile_impl(
    document: &MdocIssuerSignedDocument,
    profile: crate::MdocValidationProfile,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let authenticated =
        authenticate_issuer_signed_mdoc_with_x5chain(document, certificate_path_resolver, profile)?;
    validate_mso_time(
        &authenticated.verified.mobile_security_object.validity_info,
        now_unix,
    )?;
    validate_iaca_time(&authenticated, now_unix)?;
    Ok(authenticated.verified)
}

#[path = "verify_response_profile.rs"]
mod response_profile;
pub use response_profile::{
    verify_mdoc_device_response_with_profile, verify_mdoc_device_response_with_x5chain_and_profile,
};
