// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ciborium::value::Value;
use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_to_vec, Algorithm, CoseSignatureAlgorithm,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    build_mso_mdoc, decode_issuer_signed_item, decode_mdoc_issuer_signed_cbor,
    encode_mdoc_issuer_signed_cbor, validate_x5chain_issuer_auth_with_profile,
    verify_issuer_signed_mdoc_with_x5chain_and_profile, CoseX5ChainIssuerAuthSigner,
    IssuerAuthSigner, IssuerSignedItemBytes, MdocCertificatePathValidation, MdocElement,
    MdocEnvelopeError, MdocInvalidInputReason, MdocIssueConfig, MdocIssuerSignedDocument,
    MdocValidationProfile, MobileSecurityObject, ValidatedX5ChainIssuerAuth, ValidityInfo,
};

const NAMESPACE: &str = "example";
const NOW: u64 = 1_700_000_200;

struct Fixture {
    private: Zeroizing<Vec<u8>>,
    public: Zeroizing<Vec<u8>>,
    chain: Zeroizing<Vec<Vec<u8>>>,
    document: MdocIssuerSignedDocument,
    mso: MobileSecurityObject,
}

impl Fixture {
    fn new() -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        seed[31] = 2;
        let (public, private) =
            reallyme_crypto::dispatch::derive_keypair(reallyme_crypto::Algorithm::P256, &*seed)
                .unwrap();
        // Trust is injected. This synthetic DER is not evidence of path validation.
        let chain = Zeroizing::new(vec![vec![0x30, 3, 2, 1, 1]]);
        let signer = CoseX5ChainIssuerAuthSigner {
            algorithm: CoseSignatureAlgorithm::Es256,
            private_key: &private,
            kid: None,
            x5chain_der: &chain,
        };
        let config = MdocIssueConfig::new(
            "example.mdoc",
            ValidityInfo {
                signed: NOW - 100,
                valid_from: NOW - 100,
                valid_until: NOW + 100,
                expected_update: None,
            },
            cose_key_to_vec(
                &cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &public)
                    .unwrap(),
            )
            .unwrap()
            .to_vec(),
        );
        let (document, mso) = build_mso_mdoc(
            &config,
            &[MdocElement {
                namespace: NAMESPACE.into(),
                element_identifier: "synthetic".into(),
                element_value_cbor: vec![0xf5],
                random: Vec::new(),
            }],
            &signer,
        )
        .unwrap();
        Self {
            private,
            public: Zeroizing::new(public),
            chain,
            document,
            mso,
        }
    }

    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        CoseX5ChainIssuerAuthSigner {
            algorithm: CoseSignatureAlgorithm::Es256,
            private_key: &self.private,
            kid: None,
            x5chain_der: &self.chain,
        }
        .sign_issuer_auth(payload)
        .unwrap()
    }

    fn resign(&mut self) {
        let mso = Zeroizing::new(crate::cbor::encode_mso_cbor(&self.mso).unwrap());
        let payload = Zeroizing::new(crate::cbor::encode_tagged_cbor_bytes(&mso).unwrap());
        let auth = self.sign(&payload);
        self.document.issuer_signed.issuer_auth.zeroize();
        self.document.issuer_signed.issuer_auth = auth;
    }

    fn path(&self) -> MdocCertificatePathValidation {
        MdocCertificatePathValidation {
            public_key: Zeroizing::new(self.public.to_vec()),
            not_before_unix: NOW - 1000,
            not_after_unix: NOW + 1000,
            iaca_not_before_unix: NOW - 1000,
            iaca_not_after_unix: NOW + 1000,
        }
    }

    fn item(&self) -> &IssuerSignedItemBytes {
        &self.document.issuer_signed.name_spaces.as_ref().unwrap()[NAMESPACE][0]
    }

    fn replace_item(&mut self, bytes: &[u8], update_digest: bool) {
        let item = IssuerSignedItemBytes::from_received_cbor(bytes).unwrap();
        let id = decode_issuer_signed_item(&item).unwrap().digest_id;
        self.document
            .issuer_signed
            .name_spaces
            .as_mut()
            .unwrap()
            .get_mut(NAMESPACE)
            .unwrap()[0] = item;
        if update_digest {
            self.mso
                .value_digests
                .get_mut(NAMESPACE)
                .unwrap()
                .insert(id, crate::issue::value_digest("SHA-256", bytes).unwrap());
            self.resign();
        }
    }

    fn verify(
        &self,
        profile: MdocValidationProfile,
    ) -> Result<crate::VerifiedMdoc, MdocEnvelopeError> {
        verify_issuer_signed_mdoc_with_x5chain_and_profile(
            &self.document,
            profile,
            |_, _| Some(self.path()),
            NOW,
        )
    }
}

fn wrapped(item: &IssuerSignedItemBytes, tag: &[u8], length: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::new());
    output.extend_from_slice(tag);
    output.extend_from_slice(length);
    output.extend_from_slice(&item.bstr);
    output
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_mso_and_disclosed_items_enforce_the_iso_digest_id_range() {
    let mut fixture = Fixture::new();
    let mut item = decode_issuer_signed_item(fixture.item()).unwrap();
    for digest_id in [0, 0x7fff_ffff] {
        item.digest_id = digest_id;
        let item_bytes = crate::cbor::encode_issuer_signed_item(&item).unwrap();
        let received = crate::cbor::encode_tagged_cbor_bytes(&item_bytes.bstr).unwrap();
        fixture
            .mso
            .value_digests
            .get_mut(NAMESPACE)
            .unwrap()
            .clear();
        fixture.replace_item(&received, true);
        fixture
            .verify(MdocValidationProfile::Iso18013_5_2021)
            .unwrap();
    }

    let invalid = MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::IntegerOutOfRange);
    item.digest_id = 0x8000_0000;
    let invalid_item = crate::cbor::encode_issuer_signed_item(&item).unwrap();
    assert!(matches!(
        decode_issuer_signed_item(&invalid_item),
        Err(error) if error == invalid
    ));
    fixture
        .document
        .issuer_signed
        .name_spaces
        .as_mut()
        .unwrap()
        .get_mut(NAMESPACE)
        .unwrap()[0] = invalid_item;
    assert!(
        ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
    );

    fixture.document.issuer_signed.name_spaces = None;
    fixture
        .mso
        .value_digests
        .get_mut(NAMESPACE)
        .unwrap()
        .insert(item.digest_id, vec![0; crate::SHA256_DIGEST_LEN]);
    let inner = Zeroizing::new(crate::cbor::encode_mso_cbor(&fixture.mso).unwrap());
    let mso_bytes = Zeroizing::new(crate::cbor::encode_tagged_cbor_bytes(&inner).unwrap());
    assert!(matches!(
        crate::cbor::decode_mso_cbor_with_profile(&mso_bytes, MdocValidationProfile::Iso18013_5_2021),
        Err(error) if error == invalid
    ));
    fixture.resign();
    // x5chain verification reads the MSO signing time before resolving trust.
    assert!(
        ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn p256_device_auth_uses_es256_and_rejects_esp256_with_the_same_key() {
    use crate::{
        build_device_authentication_cbor, validate_device_auth, CoseDeviceAuthSigner,
        DeviceAuthSigner, DeviceAuthenticationInput, DeviceAuthenticationValidationInput,
    };
    use reallyme_cose::{
        cose_sign1_detached_with_signature_algorithm, cose_verify1_detached_with_exact_algorithm,
        CosePolicy,
    };

    let fixture = Fixture::new();
    let session_transcript = [0x83, 0xf6, 0xf6, 0xf6];
    let name_spaces = [0xa0];
    let encoded = Zeroizing::new(
        build_device_authentication_cbor(&DeviceAuthenticationInput {
            session_transcript_cbor: &session_transcript,
            doc_type: &fixture.mso.doc_type,
            device_name_spaces_cbor: &name_spaces,
        })
        .unwrap(),
    );
    let signature = CoseDeviceAuthSigner {
        alg: Algorithm::P256,
        private_key: &fixture.private,
        kid: Some(b"device-key"),
    }
    .sign_device_auth(&encoded)
    .unwrap();
    let receipt = cose_verify1_detached_with_exact_algorithm(
        &signature,
        &encoded,
        &[],
        &CosePolicy::default(),
        |algorithm, kid| {
            assert_eq!(algorithm, CoseSignatureAlgorithm::Es256);
            assert_eq!(kid, b"device-key");
            Some(fixture.public.to_vec())
        },
    )
    .unwrap();
    assert_eq!(receipt.cose_algorithm, CoseSignatureAlgorithm::Es256);

    let mut input = DeviceAuthenticationValidationInput {
        device_auth: &signature,
        device_key_cose_key_cbor: &fixture.mso.device_key_info.device_key_cose_key_cbor,
        expected_session_transcript_cbor: &session_transcript,
        doc_type: &fixture.mso.doc_type,
        device_name_spaces_cbor: &name_spaces,
    };
    assert_eq!(validate_device_auth(&input).unwrap(), encoded.as_slice());

    let modern_key = cose_key_to_vec(
        &reallyme_cose::cose_key_from_public_bytes(Algorithm::P256, &fixture.public).unwrap(),
    )
    .unwrap();
    input.device_key_cose_key_cbor = &modern_key;
    assert_eq!(
        (validate_device_auth(&input))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::InvalidDeviceAuthentication
        )))
    );

    let mut key: Value = ciborium::de::from_reader(modern_key.as_slice()).unwrap();
    key.as_map_mut()
        .unwrap()
        .push((Value::Integer((-4).into()), Value::Bytes(vec![0; 32])));
    let key_with_private_parameter = crate::cbor::cbor_value_to_bytes(&key).unwrap();
    input.device_key_cose_key_cbor = &key_with_private_parameter;
    assert_eq!(
        (validate_device_auth(&input))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::InvalidDeviceAuthentication
        )))
    );

    let esp256 = cose_sign1_detached_with_signature_algorithm(
        CoseSignatureAlgorithm::Esp256,
        &encoded,
        &fixture.private,
        None,
    )
    .unwrap();
    input.device_key_cose_key_cbor = &fixture.mso.device_key_info.device_key_cose_key_cbor;
    input.device_auth = &esp256;
    assert_eq!(
        (validate_device_auth(&input))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::DeviceKeyAlgorithmMismatch
        )))
    );
}

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
#[test]
fn p384_and_p521_device_auth_use_exact_iso_registrations() {
    use crate::{
        build_device_authentication_cbor, device_public_key_from_cose_key_cbor,
        validate_device_auth, CoseDeviceAuthSigner, DeviceAuthSigner, DeviceAuthenticationInput,
        DeviceAuthenticationValidationInput,
    };
    use reallyme_cose::{cose_key_from_public_bytes, cose_sign1_detached};

    let transcript = [0x83, 0xf6, 0xf6, 0xf6];
    let name_spaces = [0xa0];
    let doc_type = "example.mdoc";
    let payload = build_device_authentication_cbor(&DeviceAuthenticationInput {
        session_transcript_cbor: &transcript,
        doc_type,
        device_name_spaces_cbor: &name_spaces,
    })
    .unwrap();

    for (algorithm, registration, protected) in [
        (
            Algorithm::P384,
            CoseSignatureAlgorithm::Es384,
            [0xa1, 0x01, 0x38, 0x22],
        ),
        (
            Algorithm::P521,
            CoseSignatureAlgorithm::Es512,
            [0xa1, 0x01, 0x38, 0x23],
        ),
    ] {
        let (public, private) = reallyme_crypto::dispatch::generate_keypair(algorithm).unwrap();
        let key = cose_key_from_public_bytes(algorithm, &public).unwrap();
        let modern_key = cose_key_to_vec(&key).unwrap();
        let mut key: Value = ciborium::de::from_reader(modern_key.as_slice()).unwrap();
        let (_, key_algorithm) = key
            .as_map_mut()
            .unwrap()
            .iter_mut()
            .find(|(key, _)| {
                key.as_integer()
                    .is_some_and(|number| i128::from(number) == 3)
            })
            .unwrap();
        *key_algorithm = Value::Integer(registration.identifier().into());
        let key = crate::cbor::cbor_value_to_bytes(&key).unwrap();
        assert!(!device_public_key_from_cose_key_cbor(&key)
            .unwrap()
            .is_empty());

        let signature = CoseDeviceAuthSigner {
            alg: algorithm,
            private_key: &private,
            kid: None,
        }
        .sign_device_auth(&payload)
        .unwrap();
        let sign1: Value = ciborium::de::from_reader(signature.as_slice()).unwrap();
        assert_eq!(sign1.as_array().unwrap()[0].as_bytes().unwrap(), &protected);
        let mut input = DeviceAuthenticationValidationInput {
            device_auth: &signature,
            device_key_cose_key_cbor: &key,
            expected_session_transcript_cbor: &transcript,
            doc_type,
            device_name_spaces_cbor: &name_spaces,
        };
        assert_eq!(validate_device_auth(&input).unwrap(), payload);

        input.device_key_cose_key_cbor = &modern_key;
        assert_eq!(
            (validate_device_auth(&input))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidDeviceAuthentication
            )))
        );

        let modern = cose_sign1_detached(algorithm, &payload, &private, None).unwrap();
        input.device_key_cose_key_cbor = &key;
        input.device_auth = &modern;
        assert_eq!(
            (validate_device_auth(&input))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::DeviceKeyAlgorithmMismatch,
            )))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn issuer_item_hashes_exact_received_tag_and_bstr_headers() {
    let mut fixture = Fixture::new();
    let length = u8::try_from(fixture.item().bstr.len()).unwrap();
    for tag in [
        vec![0xd9, 0, 24],
        vec![0xda, 0, 0, 0, 24],
        vec![0xdb, 0, 0, 0, 0, 0, 0, 0, 24],
    ] {
        let received = wrapped(fixture.item(), &tag, &[0x58, length]);
        fixture.replace_item(&received, false);
        assert!(
            ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
                .err()
                .map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
        );
        fixture.replace_item(&received, true);
        fixture
            .verify(MdocValidationProfile::Iso18013_5_2021)
            .unwrap();
        assert!(
            ((fixture.verify(MdocValidationProfile::Edition2Draft))
                .err()
                .map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
        );
    }
    let received = wrapped(fixture.item(), &[0xd8, 24], &[0x5a, 0, 0, 0, length]);
    fixture.replace_item(&received, false);
    assert!(
        ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
    );
    fixture.replace_item(&received, true);
    assert!(
        ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
    );
    assert!(
        ((fixture.verify(MdocValidationProfile::Edition2Draft))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn issuer_wire_roundtrip_preserves_item_and_issuer_auth_bytes() {
    let mut fixture = Fixture::new();
    let length = u8::try_from(fixture.item().bstr.len()).unwrap();
    let received = wrapped(fixture.item(), &[0xd9, 0, 24], &[0x58, length]);
    fixture.replace_item(&received, true);
    let original = Zeroizing::new(fixture.document.issuer_signed.issuer_auth.clone());
    // Widen only the outer COSE array header. That wrapper is not part of its signature.
    assert_eq!(original[0], 0x84);
    fixture.document.issuer_signed.issuer_auth = vec![0x98, 4];
    fixture
        .document
        .issuer_signed
        .issuer_auth
        .extend_from_slice(&original[1..]);
    let encoded = Zeroizing::new(encode_mdoc_issuer_signed_cbor(&fixture.document).unwrap());
    let decoded = decode_mdoc_issuer_signed_cbor(&encoded, "example.mdoc").unwrap();
    assert_eq!(
        decoded.issuer_signed.issuer_auth,
        fixture.document.issuer_signed.issuer_auth
    );
    assert_eq!(
        decoded.issuer_signed.name_spaces.as_ref().unwrap()[NAMESPACE][0].received_cbor(),
        Some(received.as_slice())
    );
    assert_eq!(
        encode_mdoc_issuer_signed_cbor(&decoded).unwrap(),
        encoded.as_slice()
    );
    fixture.document = decoded;
    fixture.document.issuer_signed.issuer_auth.zeroize();
    fixture.document.issuer_signed.issuer_auth = original.to_vec();
    fixture
        .verify(MdocValidationProfile::Iso18013_5_2021)
        .unwrap();
}

fn extended_payload(
    fixture: &Fixture,
    version: &str,
    extra: Vec<(Value, Value)>,
) -> Zeroizing<Vec<u8>> {
    let encoded = Zeroizing::new(crate::cbor::encode_mso_cbor(&fixture.mso).unwrap());
    let mut value: Value = ciborium::de::from_reader(encoded.as_slice()).unwrap();
    let entries = value.as_map_mut().unwrap();
    for (key, value) in entries.iter_mut() {
        if key.as_text() == Some("version") {
            *value = Value::Text(version.into());
        }
    }
    entries.extend(extra);
    let inner = Zeroizing::new(crate::cbor::cbor_value_to_bytes(&value).unwrap());
    Zeroizing::new(crate::cbor::encode_tagged_cbor_bytes(&inner).unwrap())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn draft_accepts_signed_rfu_and_future_minor_preserving_original_payload() {
    let mut fixture = Fixture::new();
    let payload = extended_payload(
        &fixture,
        "1.77",
        vec![(Value::Text("future".into()), Value::Bool(true))],
    );
    fixture.document.issuer_signed.issuer_auth = fixture.sign(&payload);
    assert!(fixture
        .verify(MdocValidationProfile::Iso18013_5_2021)
        .is_err());
    let receipt = fixture
        .verify(MdocValidationProfile::Edition2Draft)
        .unwrap();
    assert_eq!(receipt.signed_mso_cbor(), payload.as_slice());
    assert_eq!(receipt.mobile_security_object().version, "1.77");
    assert_eq!(
        receipt.validation_profile(),
        MdocValidationProfile::Edition2Draft
    );
    let authenticated = validate_x5chain_issuer_auth_with_profile(
        &fixture.document.issuer_signed.issuer_auth,
        MdocValidationProfile::Edition2Draft,
        |_, _| Some(fixture.path()),
    )
    .unwrap();
    assert_eq!(authenticated.payload.as_slice(), payload.as_slice());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn draft_rejects_duplicates_bad_known_fields_unknown_major_and_unbounded_rfu() {
    let mut fixture = Fixture::new();
    for version in [
        "2.0",
        "01.0",
        "1.",
        "1.-1",
        "1.1.0",
        "1.18446744073709551616",
    ] {
        let payload = extended_payload(&fixture, version, Vec::new());
        fixture.document.issuer_signed.issuer_auth = fixture.sign(&payload);
        assert!(
            ((fixture.verify(MdocValidationProfile::Edition2Draft))
                .err()
                .map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::UnsupportedMsoVersion
                ))))
        );
    }
    for extra in [
        vec![
            (Value::Text("future".into()), Value::Bool(true)),
            (Value::Text("future".into()), Value::Null),
        ],
        vec![(Value::Text("docType".into()), Value::Bool(false))],
        vec![(Value::Integer(1.into()), Value::Bool(false))],
    ] {
        let payload = extended_payload(&fixture, "1.77", extra);
        fixture.document.issuer_signed.issuer_auth = fixture.sign(&payload);
        assert!(fixture
            .verify(MdocValidationProfile::Edition2Draft)
            .is_err());
    }
    let mut deeply_nested = Value::Null;
    for _ in 0..=crate::MAX_MDOC_CBOR_DEPTH {
        deeply_nested = Value::Array(vec![deeply_nested]);
    }
    let payload = extended_payload(
        &fixture,
        "1.77",
        vec![(Value::Text("future".into()), deeply_nested)],
    );
    fixture.document.issuer_signed.issuer_auth = fixture.sign(&payload);
    assert!(fixture
        .verify(MdocValidationProfile::Edition2Draft)
        .is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn issuer_projection_mutation_cannot_change_authenticated_received_item() {
    let mut fixture = Fixture::new();
    let bytes = fixture.item().encoded_cbor().unwrap();
    fixture.replace_item(&bytes, false);
    fixture
        .document
        .issuer_signed
        .name_spaces
        .as_mut()
        .unwrap()
        .get_mut(NAMESPACE)
        .unwrap()[0]
        .bstr[0] ^= 1;
    assert!(
        ((fixture.verify(MdocValidationProfile::Iso18013_5_2021))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
    );
    assert!(IssuerSignedItemBytes::from_received_cbor(&[0xd8, 24, 0x41]).is_err());
    assert!(IssuerSignedItemBytes::from_received_cbor(&[0xd8, 24, 0x40, 0]).is_err());
    assert!(IssuerSignedItemBytes::from_received_cbor(&[0xd8, 23, 0x40]).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn issuer_owners_zeroize_keys_certificates_payload_and_window_metadata() {
    fn protected<T: ZeroizeOnDrop>() {}
    protected::<MdocCertificatePathValidation>();
    protected::<ValidatedX5ChainIssuerAuth>();
    let fixture = Fixture::new();
    let mut path = fixture.path();
    path.zeroize();
    assert!(path.public_key.is_empty());
    assert_eq!(path.not_before_unix, 0);
    assert_eq!(path.iaca_not_after_unix, 0);
    let mut receipt = validate_x5chain_issuer_auth_with_profile(
        &fixture.document.issuer_signed.issuer_auth,
        MdocValidationProfile::Iso18013_5_2021,
        |_, _| Some(fixture.path()),
    )
    .unwrap();
    receipt.zeroize();
    assert!(receipt.payload.is_empty());
    assert!(receipt.x5chain_der.is_empty());
    assert_eq!(receipt.certificate_not_after_unix, 0);
    assert_eq!(receipt.iaca_not_before_unix, 0);
    assert!(validate_x5chain_issuer_auth_with_profile(
        &fixture.document.issuer_signed.issuer_auth,
        MdocValidationProfile::Iso18013_5_2021,
        |_, _| {
            let mut invalid = fixture.path();
            invalid.not_before_unix = u64::MAX;
            Some(invalid)
        }
    )
    .is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn draft_rfu_accepts_well_formed_scalars_outside_the_semantic_tree_adapter() {
    let mut fixture = Fixture::new();
    let mut inner = Zeroizing::new(crate::cbor::encode_mso_cbor(&fixture.mso).unwrap());
    assert_eq!(inner[0], 0xa6);
    inner[0] = 0xa7;
    // Text key "future", followed by the well-formed undefined simple value.
    inner.extend_from_slice(&[0x66, b'f', b'u', b't', b'u', b'r', b'e', 0xf7]);
    let payload = Zeroizing::new(crate::cbor::encode_tagged_cbor_bytes(&inner).unwrap());
    fixture.document.issuer_signed.issuer_auth = fixture.sign(&payload);
    let verified = fixture
        .verify(MdocValidationProfile::Edition2Draft)
        .unwrap();
    assert_eq!(verified.signed_mso_cbor(), payload.as_slice());
    assert!(fixture
        .verify(MdocValidationProfile::Iso18013_5_2021)
        .is_err());
}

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
    let issuer = &decoded.documents[0].issuer_signed;
    assert_eq!(
        issuer.issuer_signed.name_spaces.as_ref().unwrap()[NAMESPACE][0].received_cbor(),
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
