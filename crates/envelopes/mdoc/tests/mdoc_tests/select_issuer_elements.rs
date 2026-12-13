// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn device_response_round_trips_only_the_requested_namespace_and_element() {
    const SELECTED_NAMESPACE: &str = "org.iso.18013.5.1";
    const OTHER_NAMESPACE: &str = "example.private";
    const ELEMENT: &str = "family_name";
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let (device_public_key, device_private_key) = issuer_keys();
    let kid = b"issuer-mdoc-selection".to_vec();
    let issuer_signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: issuer_private_key.as_slice(),
        kid: Some(&kid),
    };
    let device_signer = CoseDeviceAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: device_private_key.as_slice(),
        kid: None,
    };
    let mut elements = sample_elements();
    // A matching element name in another namespace must never be disclosed.
    elements.push(element_for_namespace(
        OTHER_NAMESPACE.to_owned(),
        ELEMENT.to_owned(),
    ));
    let (document, _) = build_mso_mdoc(
        &valid_config_for_device_key(&device_public_key),
        &elements,
        &issuer_signer,
    )
    .unwrap();
    let transcript = session_transcript_cbor();
    let response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed: document,
            session_transcript_cbor: transcript.clone(),
            device_name_spaces_cbor: None,
            issuer_namespaces: Some(vec![IssuerNamespaceSelection {
                namespace: SELECTED_NAMESPACE.to_owned(),
                element_identifiers: vec![ELEMENT.to_owned()],
            }]),
        },
        &device_signer,
    )
    .unwrap();

    let decoded = decode_mdoc_device_response_cbor(&response).unwrap();
    assert_eq!(decoded.documents.len(), 1);
    let returned = decoded.documents.first().unwrap();
    let namespaces = returned
        .issuer_signed
        .issuer_signed
        .name_spaces
        .as_ref()
        .unwrap();
    assert_eq!(namespaces.len(), 1);
    assert!(!namespaces.contains_key(OTHER_NAMESPACE));
    let selected = namespaces.get(SELECTED_NAMESPACE).unwrap();
    assert_eq!(selected.len(), 1);
    let value = reallyme_mdoc::decode_issuer_signed_item(selected.first().unwrap()).unwrap();
    assert_eq!(value.element_identifier, ELEMENT);
    let verified = verify_mdoc_device_response(
        &response,
        resolver_for_kid(kid, issuer_public_key),
        &transcript,
        1_700_000_001,
    )
    .unwrap();
    let verified_document = verified.verified_documents().first().unwrap();
    assert!(verified_document.namespaces() == Some(namespaces));
}
