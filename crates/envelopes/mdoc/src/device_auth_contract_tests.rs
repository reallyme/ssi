// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_to_vec,
    cose_sign1_detached_with_signature_algorithm, Algorithm, CoseSignatureAlgorithm,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{build_device_authentication_cbor, DeviceAuthenticationInput};
use crate::cbor::fixture_encoding::cbor_value_to_bytes;
use crate::{
    verify_exact_device_authentication, MdocDeviceAuthenticationEvidence,
    MdocDeviceAuthenticationProfile, MdocDeviceAuthenticationVerificationInput, MdocEnvelopeError,
    MdocInvalidInputReason,
};

const CANONICAL_TRANSCRIPT: &[u8] = &[0x83, 0xd8, 24, 0x41, 0xa0, 0xf6, 0xf6];
const WIDE_TRANSCRIPT: &[u8] = &[0x83, 0xd9, 0, 24, 0x41, 0xa0, 0xf6, 0xf6];
const WIDE_NAMESPACES: &[u8] = &[0xd9, 0, 24, 0x41, 0xa0];

fn authentication(transcript: &[u8], namespaces: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        build_device_authentication_cbor(&DeviceAuthenticationInput {
            session_transcript_cbor: transcript,
            doc_type: "example.mdoc",
            device_name_spaces_cbor: namespaces,
        })
        .unwrap(),
    )
}

fn request(payload: &[u8]) -> MdocDeviceAuthenticationVerificationInput {
    let mut seed = Zeroizing::new([0; 32]);
    *seed.last_mut().unwrap() = 2;
    let (public, private) =
        reallyme_crypto::dispatch::derive_keypair(Algorithm::P256, &*seed).unwrap();
    let public = Zeroizing::new(public);
    let key = cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &public).unwrap();
    let key = cose_key_to_vec(&key).unwrap();
    let signature = cose_sign1_detached_with_signature_algorithm(
        CoseSignatureAlgorithm::Es256,
        payload,
        &private,
        None,
    )
    .unwrap();
    MdocDeviceAuthenticationVerificationInput::default()
        .with_expected_authentication_cbor(payload.to_vec())
        .with_authentication(MdocDeviceAuthenticationEvidence::DeviceSignatureCbor(
            signature.to_vec().into(),
        ))
        .with_device_key_cose_key_cbor(key.to_vec())
        .with_profile(MdocDeviceAuthenticationProfile::Iso2021)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn preserves_exact_transcript_and_received_namespace_wrappers() {
    let bytes = authentication(WIDE_TRANSCRIPT, WIDE_NAMESPACES);
    let mut expected = b"\xd8\x18\x58\x30\x84\x74DeviceAuthentication".to_vec();
    expected.extend_from_slice(WIDE_TRANSCRIPT);
    expected.extend_from_slice(b"\x6cexample.mdoc");
    expected.extend_from_slice(WIDE_NAMESPACES);
    assert_eq!(bytes.as_slice(), expected);
    assert_ne!(bytes, authentication(CANONICAL_TRANSCRIPT, WIDE_NAMESPACES));
    assert_ne!(bytes, authentication(WIDE_TRANSCRIPT, &[0xa0]));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_verification_binds_received_bytes_and_selected_encoding_profile() {
    let bytes = authentication(WIDE_TRANSCRIPT, WIDE_NAMESPACES);
    let mut input = request(&bytes);
    assert_eq!(verify_exact_device_authentication(&input), Ok(()));
    input.profile = MdocDeviceAuthenticationProfile::Edition2Draft.into();
    assert_eq!(
        (verify_exact_device_authentication(&input))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(invalid()))
    );
    input.profile = MdocDeviceAuthenticationProfile::Iso2021.into();
    input.expected_authentication_cbor = authentication(CANONICAL_TRANSCRIPT, WIDE_NAMESPACES)
        .to_vec()
        .into();
    assert_eq!(
        (verify_exact_device_authentication(&input))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            MdocEnvelopeError::InvalidDeviceSignature
        ))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_signature_verifies_after_generated_request_round_trip() {
    let payload = authentication(CANONICAL_TRANSCRIPT, &[0xa0]);
    let original = request(&payload);
    let encoded = Zeroizing::new(original.encode_to_vec());
    let mut decoded =
        MdocDeviceAuthenticationVerificationInput::decode(&mut encoded.as_slice()).unwrap();
    assert_eq!(
        decoded.expected_authentication_cbor.as_slice(),
        payload.as_slice()
    );
    assert_eq!(verify_exact_device_authentication(&decoded), Ok(()));

    decoded.expected_authentication_cbor = authentication(WIDE_TRANSCRIPT, &[0xa0]).to_vec().into();
    assert_eq!(
        verify_exact_device_authentication(&decoded)
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            MdocEnvelopeError::InvalidDeviceSignature
        ))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_verification_requires_an_explicit_profile_and_protected_owners() {
    fn owner<T: Zeroize + ZeroizeOnDrop>() {}
    owner::<MdocDeviceAuthenticationVerificationInput>();
    let bytes = authentication(CANONICAL_TRANSCRIPT, &[0xa0]);
    let mut input = request(&bytes);
    assert_eq!(verify_exact_device_authentication(&input), Ok(()));
    input.profile = MdocDeviceAuthenticationProfile::Edition2Draft.into();
    assert_eq!(verify_exact_device_authentication(&input), Ok(()));
    input.profile = MdocDeviceAuthenticationProfile::Unspecified.into();
    assert_eq!(
        (verify_exact_device_authentication(&input))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(invalid()))
    );
    input.zeroize();
    assert!(input.authentication.is_none());
    assert!(input.device_key_cose_key_cbor.is_empty());
    assert!(input.expected_authentication_cbor.is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rejects_malformed_namespace_wrappers_without_reconstruction() {
    for namespaces in [
        [0xd8, 24, 0x41, 0xf6].as_slice(),
        [0xd8, 23, 0x41, 0xa0].as_slice(),
        [0xd8, 24, 0x42, 0xa0, 0xa0].as_slice(),
        [0xd8, 24, 0x41].as_slice(),
        [0xa0, 0xa0].as_slice(),
    ] {
        assert_eq!(
            (build_device_authentication_cbor(&DeviceAuthenticationInput {
                session_transcript_cbor: CANONICAL_TRANSCRIPT,
                doc_type: "example.mdoc",
                device_name_spaces_cbor: namespaces,
            }))
            .err()
            .map(IdentityReason::from),
            Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidDeviceNameSpaces
            )))
        );
    }
}

fn invalid() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceAuthentication)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_signature_creation_rejects_invalid_p256_key_lengths() {
    use super::{CoseDeviceAuthSigner, DeviceAuthSigner};
    use reallyme_crypto::dispatch::CryptoError;

    let authentication = authentication(CANONICAL_TRANSCRIPT, &[0xa0]);
    const P256_PRIVATE_KEY_BYTES: usize = 32;
    let short = Zeroizing::new([1; P256_PRIVATE_KEY_BYTES.checked_sub(1).unwrap()]);
    let long = Zeroizing::new([1; P256_PRIVATE_KEY_BYTES.checked_add(1).unwrap()]);
    for private_key in [[].as_slice(), short.as_slice(), long.as_slice()] {
        assert_eq!(
            CoseDeviceAuthSigner {
                alg: Algorithm::P256,
                private_key,
                kid: None,
            }
            .sign_device_auth(&authentication),
            Err(MdocEnvelopeError::from_component(
                CryptoError::PRIMITIVE_INVALID_KEY,
                MdocEnvelopeError::Signing,
            )),
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[allow(clippy::unreachable)]
fn explicit_iso_api_preserves_signature_curves_and_provider_policy() {
    use super::{CoseDeviceAuthSigner, DeviceAuthSigner, DeviceAuthenticationValidationInput};
    use reallyme_cose::iso18013::Iso18013SignatureAlgorithm as Registration;
    let payload = authentication(CANONICAL_TRANSCRIPT, &[0xa0]);
    for (backend, registration) in [
        (Algorithm::P256, Registration::Es256),
        (Algorithm::P384, Registration::Es384),
        (Algorithm::P521, Registration::Es512),
        (Algorithm::Ed25519, Registration::EdDsa),
    ] {
        let length = match backend {
            Algorithm::P384 => 48,
            Algorithm::P521 => 66,
            _ => 32,
        };
        let mut seed = Zeroizing::new([0; 66].get(..length).unwrap().to_vec());
        *seed.last_mut().unwrap() = 2;
        if cfg!(all(target_arch = "wasm32", not(feature = "native")))
            && matches!(backend, Algorithm::P384 | Algorithm::P521)
        {
            // The crypto backend gates reconstruction of these two scalar keys to
            // native. The raw-key signer must preserve that typed failure.
            assert_eq!(
                CoseDeviceAuthSigner {
                    alg: backend,
                    private_key: &seed,
                    kid: None
                }
                .sign_device_auth(&payload),
                Err(MdocEnvelopeError::from_component(
                    reallyme_crypto::dispatch::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM,
                    MdocEnvelopeError::UnsupportedOperation,
                )),
            );
            continue;
        }
        let (public, private) = reallyme_crypto::dispatch::derive_keypair(backend, &seed).unwrap();
        let public = Zeroizing::new(public);
        let key = reallyme_cose::cose_key_from_public_bytes(backend, &public).unwrap();
        let encoded = cose_key_to_vec(&key).unwrap();
        let mut key: ciborium::value::Value =
            ciborium::de::from_reader(encoded.as_slice()).unwrap();
        let (_, algorithm) = key
            .as_map_mut()
            .unwrap()
            .iter_mut()
            .find(|(label, _)| {
                label
                    .as_integer()
                    .is_some_and(|label| i128::from(label) == 3)
            })
            .unwrap();
        *algorithm = ciborium::value::Value::Integer(registration.identifier().into());
        let encoded = cbor_value_to_bytes(&key).unwrap();
        let signature = CoseDeviceAuthSigner {
            alg: backend,
            private_key: &private,
            kid: None,
        }
        .sign_device_auth(&payload)
        .unwrap();
        let mut input = MdocDeviceAuthenticationVerificationInput::default()
            .with_expected_authentication_cbor(payload.to_vec())
            .with_device_key_cose_key_cbor(encoded)
            .with_authentication(MdocDeviceAuthenticationEvidence::DeviceSignatureCbor(
                signature.into(),
            ))
            .with_profile(MdocDeviceAuthenticationProfile::Iso2021);
        assert_eq!(verify_exact_device_authentication(&input), Ok(()));
        assert_eq!(
            super::validate_device_auth(&DeviceAuthenticationValidationInput {
                device_auth: match input.authentication.as_ref().unwrap() {
                    MdocDeviceAuthenticationEvidence::DeviceSignatureCbor(bytes) => bytes,
                    _ => unreachable!(),
                },
                device_key_cose_key_cbor: &input.device_key_cose_key_cbor,
                expected_session_transcript_cbor: CANONICAL_TRANSCRIPT,
                doc_type: "example.mdoc",
                device_name_spaces_cbor: &[0xa0],
            })
            .unwrap(),
            payload.as_slice()
        );

        // An absent key algorithm inherits the exact ISO suite from its
        // authenticated type and curve, including legacy EdDSA/Ed25519.
        key.as_map_mut().unwrap().retain(|(label, _)| {
            !label
                .as_integer()
                .is_some_and(|label| i128::from(label) == 3)
        });
        input.device_key_cose_key_cbor = cbor_value_to_bytes(&key).unwrap().into();
        assert_eq!(verify_exact_device_authentication(&input), Ok(()));

        // A mathematically compatible modern registration is still a
        // conflicting restriction and cannot authorize an ISO signature.
        key.as_map_mut().unwrap().push((
            ciborium::value::Value::Integer(3.into()),
            ciborium::value::Value::Integer(
                match backend {
                    Algorithm::P256 => CoseSignatureAlgorithm::Esp256,
                    Algorithm::P384 => CoseSignatureAlgorithm::Esp384,
                    Algorithm::P521 => CoseSignatureAlgorithm::Esp512,
                    Algorithm::Ed25519 => CoseSignatureAlgorithm::Ed25519,
                    _ => unreachable!(),
                }
                .identifier()
                .into(),
            ),
        ));
        input.device_key_cose_key_cbor = cbor_value_to_bytes(&key).unwrap().into();
        assert_eq!(
            (verify_exact_device_authentication(&input))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(invalid()))
        );
    }
}
