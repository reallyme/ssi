// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn iso23220_relationship_accepts_clause_cddl_shape() {
    let encoded = ciborium_bytes(&CiboriumValue::Array(vec![CiboriumValue::Map(vec![
        (
            CiboriumValue::Text("family_name".to_owned()),
            CiboriumValue::Text("Example".to_owned()),
        ),
        (
            CiboriumValue::Text("birth_date".to_owned()),
            CiboriumValue::Map(vec![(
                CiboriumValue::Text("birth_date".to_owned()),
                CiboriumValue::Text("2000-01-01".to_owned()),
            )]),
        ),
    ])]));

    let value = parse_iso23220_relationship_value(&encoded).unwrap();
    assert_eq!(value.relationship_count(), 1);
    let element = iso23220_relationship_element(
        Iso23220RelationshipKind::LegalRepresentative,
        value,
        vec![7_u8; 16],
    )
    .unwrap();

    assert_eq!(element.namespace, ISO_23220_NAMESPACE);
    assert_eq!(element.element_identifier, "legal_representative");
    assert_eq!(element.element_value_cbor, encoded);
}

#[test]
fn iso23220_relationship_accepts_empty_personal_data_map() {
    let encoded = ciborium_bytes(&CiboriumValue::Array(vec![CiboriumValue::Map(vec![])]));

    let value = parse_iso23220_relationship_value(&encoded).unwrap();

    assert_eq!(value.relationship_count(), 1);
    assert_eq!(value.as_cbor(), encoded);
}

#[test]
fn iso23220_relationship_rejects_table_text_array_shape() {
    let encoded = ciborium_bytes(&CiboriumValue::Array(vec![CiboriumValue::Text(
        "family_name".to_owned(),
    )]));

    let error = match parse_iso23220_relationship_value(&encoded) {
        Ok(_) => MdocEnvelopeError::UnsupportedOperation,
        Err(error) => error,
    };

    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::MalformedIso23220Relationship
        ))
    );
}

#[test]
fn iso23220_relationship_rejects_duplicate_personal_data_identifier() {
    let encoded = ciborium_bytes(&CiboriumValue::Array(vec![CiboriumValue::Map(vec![
        (
            CiboriumValue::Text("family_name".to_owned()),
            CiboriumValue::Text("First".to_owned()),
        ),
        (
            CiboriumValue::Text("family_name".to_owned()),
            CiboriumValue::Text("Second".to_owned()),
        ),
    ])]));

    let error = match parse_iso23220_relationship_value(&encoded) {
        Ok(_) => MdocEnvelopeError::UnsupportedOperation,
        Err(error) => error,
    };

    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::DuplicateCborMapKey
        ))
    );
}

fn issued_iso23220_relationship() -> (reallyme_mdoc::MdocIssuerSignedDocument, Vec<u8>, Vec<u8>) {
    let contents = ciborium_bytes(&CiboriumValue::Array(vec![CiboriumValue::Map(vec![(
        CiboriumValue::Text("family_name".to_owned()),
        CiboriumValue::Text("Example".to_owned()),
    )])]));
    let relationship = iso23220_relationship_element(
        Iso23220RelationshipKind::Parent,
        parse_iso23220_relationship_value(&contents).unwrap(),
        vec![1; 16],
    )
    .unwrap();
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let kid = b"iso-relationship-issuer".to_vec();
    let signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: &issuer_private_key,
        kid: Some(&kid),
    };
    let (document, _) = build_mso_mdoc(&valid_config(), &[relationship], &signer).unwrap();
    (document, kid, issuer_public_key)
}

#[test]
fn iso23220_issuance_and_verification_preserve_the_literal_reviewed_namespace() {
    let (issued, kid, issuer_public_key) = issued_iso23220_relationship();
    let bytes = encode_mdoc_issuer_signed_cbor(&issued).unwrap();
    let decoded = decode_mdoc_issuer_signed_cbor(&bytes, issued.doc_type.as_str()).unwrap();
    let verified = verify_issuer_signed_mdoc(
        &decoded,
        resolver_for_kid(kid, issuer_public_key),
        1_700_000_001,
    )
    .unwrap();
    let namespaces = verified.namespaces().unwrap();
    assert_eq!(
        namespaces.keys().map(String::as_str).collect::<Vec<_>>(),
        ["org.iso.23220.1"]
    );
    assert!(verified
        .mobile_security_object()
        .value_digests
        .contains_key("org.iso.23220.1"));
}

#[test]
fn iso23220_verification_rejects_substitution_of_a_similar_namespace() {
    let (issued, kid, issuer_public_key) = issued_iso23220_relationship();
    for alternative in ["org.iso.23220.2", "ORG.iso.23220.1", "org.iso.18013.5.1"] {
        let mut altered = issued.clone();
        let namespaces = altered.issuer_signed.name_spaces.as_mut().unwrap();
        let elements = namespaces.remove("org.iso.23220.1").unwrap();
        namespaces.insert(alternative.to_owned(), elements);
        assert!(matches!(
            verify_issuer_signed_mdoc(
                &altered,
                resolver_for_kid(kid.clone(), issuer_public_key.clone()),
                1_700_000_001,
            ),
            Err(MdocEnvelopeError::InvalidDigest)
        ));
    }
}

fn issued_iso23220_semantics() -> (reallyme_mdoc::MdocIssuerSignedDocument, Vec<u8>, Vec<u8>) {
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let issuer_private_key = zeroize::Zeroizing::new(issuer_private_key);
    let kid = b"iso-eid-semantics".to_vec();
    let signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: &issuer_private_key,
        kid: Some(&kid),
    };
    let fields = [
        MdocElement {
            namespace: ISO_23220_NAMESPACE.to_owned(),
            element_identifier: "sex".to_owned(),
            element_value_cbor: ciborium_bytes(&CiboriumValue::Integer(1.into())),
            random: Vec::new(),
        },
        MdocElement {
            namespace: ISO_23220_NAMESPACE.to_owned(),
            element_identifier: "expiry_date".to_owned(),
            element_value_cbor: ciborium_bytes(&CiboriumValue::Tag(
                1004,
                Box::new(CiboriumValue::Text("2020-01-01".to_owned())),
            )),
            random: Vec::new(),
        },
    ];
    let mut config = valid_config();
    config.doc_type = "org.example.generic-eid".to_owned();
    let (document, _) = build_mso_mdoc(&config, &fields, &signer).unwrap();
    (document, kid, issuer_public_key)
}

#[test]
fn iso23220_proof_preserves_sex_and_document_expiry_as_separate_elements() {
    let (document, kid, key) = issued_iso23220_semantics();
    let bytes = encode_mdoc_issuer_signed_cbor(&document).unwrap();
    let decoded = decode_mdoc_issuer_signed_cbor(&bytes, document.doc_type.as_str()).unwrap();
    let verified =
        verify_issuer_signed_mdoc(&decoded, resolver_for_kid(kid, key), 1_700_000_010).unwrap();
    let namespace = verified
        .namespaces()
        .unwrap()
        .get(ISO_23220_NAMESPACE)
        .unwrap();
    let claims = namespace
        .iter()
        .map(|item| reallyme_mdoc::decode_issuer_signed_item(item).unwrap())
        .map(|item| {
            (
                item.element_identifier.clone(),
                item.element_value_cbor.clone(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(claims.len(), 2);
    assert_eq!(
        claims.get("sex"),
        Some(&ciborium_bytes(&CiboriumValue::Integer(1.into())))
    );
    assert!(!claims.contains_key("gender"));
    assert_eq!(
        claims.get("expiry_date"),
        Some(&ciborium_bytes(&CiboriumValue::Tag(
            1004,
            Box::new(CiboriumValue::Text("2020-01-01".to_owned()))
        )))
    );
    assert_eq!(
        verified.mobile_security_object().validity_info.valid_until,
        1_800_000_000
    );
}

#[test]
fn iso23220_rejects_expired_proof_and_json_in_the_issuer_signed_cbor_boundary() {
    let (document, kid, key) = issued_iso23220_semantics();
    assert!(matches!(
        verify_issuer_signed_mdoc(&document, resolver_for_kid(kid, key), 1_800_000_000),
        Err(MdocEnvelopeError::Expired)
    ));
    let compatibility_projection = zeroize::Zeroizing::new(
        serde_json::to_vec(
            &reallyme_ssi_proto::generated::legacy_mdoc::MdocIssuerSignedDocument::from(&document),
        )
        .unwrap(),
    );
    let json_claims = br#"{"issuer":"https://issuer.example","subject":{"sex":1}}"#;
    for raw in [compatibility_projection.as_slice(), json_claims] {
        let error = decode_mdoc_issuer_signed_cbor(raw, document.doc_type.as_str())
            .err()
            .unwrap();
        assert_eq!(
            IdentityReason::from(error),
            IdentityReason::from(MdocEnvelopeError::Cbor)
        );
    }
}
