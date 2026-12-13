// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    validate_mso_time, verified_mdoc_from_mso_cbor_with_profile, verify_mdoc_device_response_with,
    VerifiedMdoc, VerifiedMdocDeviceResponse,
};
use crate::{
    validate_ml_dsa_x5chain_issuer_auth, MdocCertificatePathValidation, MdocEnvelopeError,
    MdocIssuerSignedDocument, MdocMlDsa87IssuerCertificatePathValidation, MdocValidationProfile,
};
use reallyme_cose::CoseSignatureAlgorithm;

/// Verify a ReallyMe DeviceResponse with an ML-DSA-87 issuer certificate.
///
/// The trusted resolver authenticates the path and current revocation. This
/// function binds the resolved key to the leaf and the holder to the session.
pub fn verify_mdoc_device_response_with_ml_dsa_87<F>(
    device_response_cbor: &[u8],
    certificate_path_resolver: F,
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError>
where
    F: Fn(&[Vec<u8>], u64) -> Option<MdocMlDsa87IssuerCertificatePathValidation>,
{
    verify_mdoc_device_response_with_ml_dsa(
        device_response_cbor,
        CoseSignatureAlgorithm::MlDsa87,
        |chain, signed| {
            let mut path = certificate_path_resolver(chain, signed)?;
            Some(MdocCertificatePathValidation {
                public_key: std::mem::take(&mut path.public_key_raw).into_zeroizing(),
                not_before_unix: path.not_before_unix,
                not_after_unix: path.not_after_unix,
                iaca_not_before_unix: path.issuing_path_not_before_unix,
                iaca_not_after_unix: path.issuing_path_not_after_unix,
            })
        },
        expected_session_transcript_cbor,
        now_unix,
    )
}

/// Verify a DeviceResponse whose issuer uses one explicitly selected RFC 9964 suite.
///
/// The caller authenticates the original leaf-first certificate path, signer
/// profile and revocation. SSI verifies IssuerAuth, current IACA and MSO
/// validity, and binds DeviceAuth to the device key in the verified MSO and
/// the expected session transcript.
pub fn verify_mdoc_device_response_with_ml_dsa(
    device_response_cbor: &[u8],
    algorithm: CoseSignatureAlgorithm,
    certificate_path_resolver: impl Fn(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError> {
    let profile = MdocValidationProfile::default();
    verify_mdoc_device_response_with(
        device_response_cbor,
        |document| {
            verify_ml_dsa_document(document, algorithm, &certificate_path_resolver, now_unix)
        },
        expected_session_transcript_cbor,
        now_unix,
        profile,
    )
}

/// Verifies an issuer-signed mdoc under one explicitly selected RFC 9964 suite.
///
/// The resolver authenticates the path, document-signer profile, and revocation.
/// SSI binds the returned public key to the original leaf and checks the
/// authenticated MSO and current trust-anchor validity before wallet import.
pub fn verify_issuer_signed_mdoc_with_ml_dsa(
    document: &MdocIssuerSignedDocument,
    algorithm: CoseSignatureAlgorithm,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let verified =
        verify_ml_dsa_document(document, algorithm, certificate_path_resolver, now_unix)?;
    validate_mso_time(&verified.mobile_security_object.validity_info, now_unix)?;
    Ok(verified)
}

fn verify_ml_dsa_document(
    document: &MdocIssuerSignedDocument,
    algorithm: CoseSignatureAlgorithm,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let profile = MdocValidationProfile::default();
    let issuer = validate_ml_dsa_x5chain_issuer_auth(
        document.issuer_signed.issuer_auth.as_slice(),
        profile,
        algorithm,
        certificate_path_resolver,
    )?;
    if !(issuer.iaca_not_before_unix..=issuer.iaca_not_after_unix).contains(&now_unix) {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    verified_mdoc_from_mso_cbor_with_profile(document, &issuer.payload, profile)
}
