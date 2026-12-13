// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn verify_device_document(
    document: &MdocDeviceDocument,
    issuer_auth_verifier: impl FnOnce(
        &MdocIssuerSignedDocument,
    ) -> Result<VerifiedMdoc, MdocEnvelopeError>,
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
    device_auth_verifier: impl FnOnce(
        &DeviceAuthenticationValidationInput<'_>,
    ) -> Result<(), MdocEnvelopeError>,
    device_claims_authorizer: impl FnOnce(
        Option<&crate::DeviceKeyAuthorizations>,
        &[u8],
    ) -> Result<(), MdocEnvelopeError>,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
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

    authenticate_device_document(
        PresentedDeviceData {
            document_type: document.doc_type.as_str(),
            signature: document.device_signed.device_auth.as_slice(),
            namespaces: document.device_signed.name_spaces_cbor.as_slice(),
            transcript: expected_session_transcript_cbor,
        },
        now_unix,
        || issuer_auth_verifier(&document.issuer_signed),
        |verified| {
            let mso = &verified.mobile_security_object;
            MsoDeviceEvidence {
                key: mso.device_key_info.device_key_cose_key_cbor.as_slice(),
                authorizations: mso.device_key_info.key_authorizations.as_ref(),
                validity: &mso.validity_info,
            }
        },
        device_auth_verifier,
        device_claims_authorizer,
    )
}

struct PresentedDeviceData<'a> {
    document_type: &'a str,
    signature: &'a [u8],
    namespaces: &'a [u8],
    transcript: &'a [u8],
}

struct MsoDeviceEvidence<'a> {
    key: &'a [u8],
    authorizations: Option<&'a crate::DeviceKeyAuthorizations>,
    validity: &'a crate::ValidityInfo,
}

fn authenticate_device_document<Authenticated>(
    presented: PresentedDeviceData<'_>,
    now_unix: u64,
    authenticate_issuer: impl FnOnce() -> Result<Authenticated, MdocEnvelopeError>,
    mso_device_evidence: impl for<'a> FnOnce(&'a Authenticated) -> MsoDeviceEvidence<'a>,
    authenticate_device: impl FnOnce(&DeviceAuthenticationValidationInput<'_>) -> Result<(), MdocEnvelopeError>,
    authorize_device_claims: impl FnOnce(Option<&crate::DeviceKeyAuthorizations>, &[u8]) -> Result<(), MdocEnvelopeError>,
) -> Result<Authenticated, MdocEnvelopeError> {
    let authenticated = authenticate_issuer()?;
    let mso = mso_device_evidence(&authenticated);
    validate_mso_time(mso.validity, now_unix)?;
    // ISO/IEC 18013-5 §9.1.3.5 binds device authentication to the
    // issuer-authenticated MSO key, the verifier's exact SessionTranscript,
    // and the presented namespaces (CVE-2026-77456).
    authenticate_device(&DeviceAuthenticationValidationInput {
        device_auth: presented.signature,
        device_key_cose_key_cbor: mso.key,
        expected_session_transcript_cbor: presented.transcript,
        doc_type: presented.document_type,
        device_name_spaces_cbor: presented.namespaces,
    })?;
    authorize_device_claims(mso.authorizations, presented.namespaces)?;
    Ok(authenticated)
}
