// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared device-MAC dispatch, exact payload binding and failure contracts.

#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_cose::{CoseMacAlgorithm, CoseMacKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    verify_exact_device_authentication, verify_exact_device_authentication_with_mac_key,
    MdocDeviceAuthenticationEvidence, MdocDeviceAuthenticationProfile,
    MdocDeviceAuthenticationVerificationInput, MdocEnvelopeError, MdocInvalidInputReason,
};

// Independently calculated with Python's standard-library HMAC-SHA256 over
// ["MAC0", h'a10105', h'', DeviceAuthenticationBytes], key = 32 bytes of 0x0b.
// This is a synthetic format-layer vector, not a complete reader transaction.
const EXPECTED: &[u8] = b"\xd8\x18\x58\x2e\x84\x74DeviceAuthentication\x83\xd8\x18\x41\xa0\xf6\xf6\x6cexample.mdoc\xd8\x18\x41\xa0";
const MAC: &[u8] = b"\x84\x43\xa1\x01\x05\xa0\xf6\x58\x20\x85\xaa\x24\xdd\x4c\xc2\x29\xf1\x4f\xb9\xed\xaf\x76\xc9\x2d\x23\x52\x5c\x5d\x91\x07\xb9\x6c\xc8\xe3\x88\x7e\x5c\x6e\x04\x2c\x95";

fn input(mac: &[u8]) -> MdocDeviceAuthenticationVerificationInput {
    MdocDeviceAuthenticationVerificationInput::default()
        .with_authentication(MdocDeviceAuthenticationEvidence::DeviceMacCbor(
            mac.to_vec().into(),
        ))
        .with_expected_authentication_cbor(EXPECTED.to_vec())
        .with_profile(MdocDeviceAuthenticationProfile::Iso2021)
}

fn key(byte: u8) -> CoseMacKey {
    CoseMacKey::new(
        CoseMacAlgorithm::Hmac256_256,
        Zeroizing::new(vec![byte; 32]),
    )
    .unwrap()
}

fn invalid() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceAuthentication)
}

fn cose_failure(reason: reallyme_cose::CoseMac0ErrorReason) -> MdocEnvelopeError {
    MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
        reason,
        invalid().into(),
    ))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_mac_verifies_after_generated_request_round_trip() {
    use crate::{build_device_authentication_cbor, DeviceAuthenticationInput};

    let payload = Zeroizing::new(
        build_device_authentication_cbor(&DeviceAuthenticationInput {
            session_transcript_cbor: b"\x83\xd8\x18\x41\xa0\xf6\xf6",
            doc_type: "example.mdoc",
            device_name_spaces_cbor: b"\xd8\x18\x41\xa0",
        })
        .unwrap(),
    );
    assert_eq!(payload.as_slice(), EXPECTED);

    let request = input(MAC).with_expected_authentication_cbor(payload.to_vec());
    let wire = Zeroizing::new(request.encode_to_vec());
    let mut decoded =
        MdocDeviceAuthenticationVerificationInput::decode(&mut wire.as_slice()).unwrap();
    let key = key(0x0b);
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&decoded, &key),
        Ok(())
    );

    // A different, valid document type must fail MAC verification after decoding.
    let changed_payload = Zeroizing::new(
        build_device_authentication_cbor(&DeviceAuthenticationInput {
            session_transcript_cbor: b"\x83\xd8\x18\x41\xa0\xf6\xf6",
            doc_type: "example.other",
            device_name_spaces_cbor: b"\xd8\x18\x41\xa0",
        })
        .unwrap(),
    );
    decoded.expected_authentication_cbor = changed_payload.to_vec().into();
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&decoded, &key),
        Err(cose_failure(
            reallyme_cose::CoseMac0ErrorReason::AuthenticationFailed
        )),
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independent_device_mac_vector_binds_exact_expected_bytes_and_mechanism() {
    let key = key(0x0b);
    let mut input = input(MAC);
    for profile in [
        MdocDeviceAuthenticationProfile::Iso2021,
        MdocDeviceAuthenticationProfile::Edition2Draft,
    ] {
        input.profile = profile.into();
        assert_eq!(
            verify_exact_device_authentication_with_mac_key(&input, &key),
            Ok(())
        );
    }
    assert_eq!(verify_exact_device_authentication(&input), Err(invalid()));
    input.authentication = Some(MdocDeviceAuthenticationEvidence::DeviceSignatureCbor(
        MAC.to_vec().into(),
    ));
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&input, &key),
        Err(invalid())
    );
    input.authentication = None;
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&input, &key),
        Err(invalid())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_mac_rejects_altered_authentication_key_and_missing_context() {
    let good = key(0x0b);
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&input(MAC), &key(0x0c)),
        Err(cose_failure(
            reallyme_cose::CoseMac0ErrorReason::AuthenticationFailed
        ))
    );
    let mut altered = MAC.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&input(&altered), &good),
        Err(cose_failure(
            reallyme_cose::CoseMac0ErrorReason::AuthenticationFailed
        ))
    );
    let mut request = input(MAC);
    request.expected_authentication_cbor = request
        .expected_authentication_cbor
        .as_slice()
        .iter()
        .map(|byte| if *byte == b'e' { b'E' } else { *byte })
        .collect::<Vec<_>>()
        .into();
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&request, &good),
        Err(invalid())
    );
    let mut request = input(MAC);
    request.device_key_cose_key_cbor = vec![0xa0].into();
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&request, &good),
        Err(invalid())
    );
    let mut request = input(MAC);
    request.profile = MdocDeviceAuthenticationProfile::Unspecified.into();
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&request, &good),
        Err(invalid())
    );
    let wrong_registration =
        CoseMacKey::new(CoseMacAlgorithm::Hmac256_64, Zeroizing::new(vec![0x0b; 32])).unwrap();
    assert_eq!(
        verify_exact_device_authentication_with_mac_key(&input(MAC), &wrong_registration),
        Err(invalid())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_mac_rejects_forbidden_headers_envelopes_and_resource_excess() {
    let key = key(0x0b);
    let tag = MAC.get(MAC.len().checked_sub(32).unwrap()..).unwrap();
    use reallyme_cose::CoseMac0ErrorReason as Reason;
    for (prefix, reason) in [
        (
            [0xd1, 0x84, 0x43, 0xa1, 1, 5, 0xa0, 0xf6, 0x58, 32].as_slice(),
            None,
        ), // Tagged.
        (
            [0x84, 0x43, 0xa1, 1, 5, 0xa0, 0x40, 0x58, 32].as_slice(),
            Some(Reason::DetachedPayloadRequired),
        ),
        (
            [0x84, 0x43, 0xa1, 1, 6, 0xa0, 0xf6, 0x58, 32].as_slice(),
            Some(Reason::UnsupportedAlgorithm),
        ),
        (
            [0x84, 0x45, 0xa2, 1, 5, 1, 5, 0xa0, 0xf6, 0x58, 32].as_slice(),
            None,
        ), // Duplicate.
        (
            [0x84, 0x43, 0xa1, 1, 5, 0xa1, 1, 5, 0xf6, 0x58, 32].as_slice(),
            None,
        ), // Shadowed.
        (
            [0x84, 0x45, 0xa2, 1, 5, 4, 0x40, 0xa0, 0xf6, 0x58, 32].as_slice(),
            None,
        ), // Outside subset.
        (
            [0x84, 0x44, 0xa1, 1, 0x18, 5, 0xa0, 0xf6, 0x58, 32].as_slice(),
            None,
        ), // Nonminimum.
    ] {
        let mut mac = prefix.to_vec();
        mac.extend_from_slice(tag);
        assert_eq!(
            verify_exact_device_authentication_with_mac_key(&input(&mac), &key),
            Err(reason.map_or_else(invalid, cose_failure))
        );
    }
    let mut trailing = MAC.to_vec();
    trailing.push(0xf6);
    for bytes in [
        trailing,
        MAC.get(..MAC.len().checked_sub(1).unwrap())
            .unwrap()
            .to_vec(),
        vec![0; MAX_FIXTURE_MDOC_CBOR_INPUT_BYTES],
    ] {
        assert_eq!(
            verify_exact_device_authentication_with_mac_key(&input(&bytes), &key),
            Err(invalid())
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authentication_choice_has_generated_cleanup_and_redacted_diagnostics() {
    fn owner<T: Zeroize + ZeroizeOnDrop>() {}
    owner::<MdocDeviceAuthenticationEvidence>();
    owner::<MdocDeviceAuthenticationVerificationInput>();
    let mut input = input(MAC);
    assert!(!format!("{input:?}").contains("example.mdoc"));
    input.zeroize();
    assert!(input.expected_authentication_cbor.is_empty());
    assert!(input.authentication.is_none());
}

const MAX_FIXTURE_MDOC_CBOR_INPUT_BYTES: usize =
    crate::MAX_MDOC_CBOR_INPUT_BYTES.checked_add(1).unwrap();
