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
    // Device authentication binds the issuer-authenticated MSO key to the
    // verifier's exact SessionTranscript and the presented namespaces.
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

fn validate_device_key_authorizations(
    authorizations: Option<&crate::DeviceKeyAuthorizations>,
    device_name_spaces_cbor: &[u8],
) -> Result<(), MdocEnvelopeError> {
    let namespaces = crate::cbor::cbor_bytes_to_value(device_name_spaces_cbor).map_err(|_| {
        MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceNameSpaces)
    })?;
    let namespace_entries =
        crate::cbor::expect_map(&namespaces, MdocInvalidInputReason::InvalidDeviceNameSpaces)?;
    authorize_device_namespace_entries(authorizations, namespace_entries)
}

fn authorize_device_namespace_entries(
    authorizations: Option<&crate::DeviceKeyAuthorizations>,
    namespace_entries: &[(ciborium::value::Value, ciborium::value::Value)],
) -> Result<(), MdocEnvelopeError> {
    let Some(authorizations) = authorizations else {
        return if namespace_entries.is_empty() {
            Ok(())
        } else {
            Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidDeviceAuthentication,
            ))
        };
    };
    crate::validate_device_key_authorizations::validate_device_key_authorizations(authorizations)?;
    for (namespace, elements) in namespace_entries {
        let ciborium::value::Value::Text(namespace) = namespace else {
            return Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidDeviceNameSpaces,
            ));
        };
        let authorized_elements =
            match device_namespace_grant(&authorizations.name_spaces, namespace, |name| {
                authorizations.data_elements.get(name).map(Vec::as_slice)
            }) {
                Some(DeviceNamespaceGrant::All) => continue,
                Some(DeviceNamespaceGrant::Elements(elements)) => elements,
                None => {
                    return Err(MdocEnvelopeError::InvalidInput(
                        MdocInvalidInputReason::InvalidDeviceAuthentication,
                    ))
                }
            };
        let elements =
            crate::cbor::expect_map(elements, MdocInvalidInputReason::InvalidDeviceNameSpaces)?;
        for (element, _) in elements {
            let ciborium::value::Value::Text(element) = element else {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceNameSpaces,
                ));
            };
            if !device_element_allowed(authorized_elements, element) {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceAuthentication,
                ));
            }
        }
    }
    Ok(())
}

enum DeviceNamespaceGrant<'a> {
    All,
    Elements(&'a [String]),
}

fn device_namespace_grant<'a>(
    whole_namespaces: &[String],
    namespace: &str,
    allowed_elements: impl FnOnce(&str) -> Option<&'a [String]>,
) -> Option<DeviceNamespaceGrant<'a>> {
    if whole_namespaces
        .iter()
        .any(|authorized| authorized == namespace)
    {
        Some(DeviceNamespaceGrant::All)
    } else {
        allowed_elements(namespace).map(DeviceNamespaceGrant::Elements)
    }
}

fn device_element_allowed(elements: &[String], element: &str) -> bool {
    elements.iter().any(|authorized| authorized == element)
}
