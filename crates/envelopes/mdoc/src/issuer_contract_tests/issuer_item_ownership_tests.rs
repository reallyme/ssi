// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_response_forwarding_keeps_received_issuer_item_wrappers() {
    let mut fixture = Fixture::new();
    let length = u8::try_from(fixture.item().bstr.len()).unwrap();
    let received = wrapped(fixture.item(), &[0xd9, 0, 24], &[0x58, length]);
    fixture.replace_item(&received, true);
    let response = crate::MdocDeviceResponse {
        version: "1.0".into(),
        status: 0,
        documents: vec![crate::MdocDeviceDocument {
            doc_type: "example.mdoc".into(),
            issuer_signed: fixture.document.clone(),
            device_signed: crate::MdocDeviceSigned {
                name_spaces_cbor: vec![0xa0],
                device_auth: vec![0x84, 0x40, 0xa0, 0xf6, 0x40],
            },
        }],
    };
    let bytes = Zeroizing::new(crate::encode_mdoc_device_response_cbor(&response).unwrap());
    let decoded = crate::decode_mdoc_device_response_cbor(&bytes).unwrap();
    let issuer = &decoded.documents.first().unwrap().issuer_signed;
    assert_eq!(
        issuer
            .issuer_signed
            .name_spaces
            .as_ref()
            .unwrap()
            .get(NAMESPACE)
            .unwrap()
            .first()
            .unwrap()
            .received_cbor(),
        Some(received.as_slice())
    );
    verify_issuer_signed_mdoc_with_x5chain_and_profile(
        issuer,
        MdocValidationProfile::Iso18013_5_2021,
        |_, _| Some(fixture.path()),
        NOW,
    )
    .unwrap();
    assert_eq!(
        crate::encode_mdoc_device_response_cbor(&decoded).unwrap(),
        bytes.as_slice()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn issuer_failure_paths_keep_protected_resolver_results_and_receipts() {
    let mut fixture = Fixture::new();
    let calls = std::cell::Cell::new(0);
    let mut tampered = Zeroizing::new(fixture.document.issuer_signed.issuer_auth.clone());
    *tampered.last_mut().unwrap() ^= 1;
    let result = validate_x5chain_issuer_auth_with_profile(
        &tampered,
        MdocValidationProfile::Iso18013_5_2021,
        |_, _| {
            calls.set(calls.get() + 1);
            Some(fixture.path())
        },
    );
    assert!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
    );
    assert_eq!(calls.get(), 1);
    let result = validate_x5chain_issuer_auth_with_profile(
        &fixture.document.issuer_signed.issuer_auth,
        MdocValidationProfile::Iso18013_5_2021,
        |_, _| {
            let mut path = fixture.path();
            path.not_before_unix = NOW;
            Some(path)
        },
    );
    assert!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
    );
    fixture.mso.validity_info.valid_until = fixture.mso.validity_info.valid_from;
    fixture.resign();
    assert!(
        ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidValidityWindow
            ))))
    );
    // A valid first identifying field followed by invalid UTF-8 or a scalar
    // unsupported by the semantic tree must fail before that tree allocates.
    for suffix in [vec![0x61, 0xff], vec![0xf7]] {
        let mut bytes = Zeroizing::new(vec![0x82, 0x63, b'P', b'I', b'I']);
        bytes.extend_from_slice(&suffix);
        assert!(
            ((crate::cbor::cbor_bytes_to_value(&bytes))
                .err()
                .map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::Cbor)))
        );
    }
}
