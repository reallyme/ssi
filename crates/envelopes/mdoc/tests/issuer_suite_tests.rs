// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact issuer-suite, certificate binding, time, and authenticated-byte contracts.

#![cfg(feature = "mdoc-crypto")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::unreachable)]

use envelopes_x509::{
    certificate_subject_public_key_info, parse_cert_der, verify_chain_signatures_pure_rust,
    X509Chain,
};
use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_to_vec, CoseSignatureAlgorithm,
};
use reallyme_mdoc::{
    build_mso_mdoc, validate_x5chain_issuer_auth_with_policy,
    verify_issuer_signed_mdoc_with_x5chain_policy, CoseX5ChainIssuerAuthSigner, IssuerAuthSigner,
    MdocElement, MdocEnvelopeError, MdocIssueConfig, MdocIssuerAuthenticationPolicy,
    MdocIssuerAuthenticationSuite, MdocIssuerCertificatePathValidation, MdocIssuerSignedDocument,
    MdocValidationProfile, ValidityInfo,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_200;
const ROOT: &[u8] = include_bytes!("fixtures/issuer_suites/iaca.der");
const SUITES: &[MdocIssuerAuthenticationSuite] = &[
    MdocIssuerAuthenticationSuite::Es256P256,
    MdocIssuerAuthenticationSuite::Es384P384,
    MdocIssuerAuthenticationSuite::Es512P521,
];

struct Fixture {
    suite: MdocIssuerAuthenticationSuite,
    registration: CoseSignatureAlgorithm,
    private: Zeroizing<Vec<u8>>,
    public: Zeroizing<Vec<u8>>,
    certificates: Zeroizing<Vec<Vec<u8>>>,
    document: MdocIssuerSignedDocument,
}

fn policy(suites: &[MdocIssuerAuthenticationSuite]) -> MdocIssuerAuthenticationPolicy {
    MdocIssuerAuthenticationPolicy {
        allowed_suites: suites.iter().copied().map(Into::into).collect(),
    }
}

impl Fixture {
    fn new(suite: MdocIssuerAuthenticationSuite) -> Self {
        let (registration, width, scalar, leaf): (_, usize, u8, &[u8]) = match suite {
            MdocIssuerAuthenticationSuite::Es256P256 => (
                CoseSignatureAlgorithm::Es256,
                32,
                3,
                include_bytes!("fixtures/issuer_suites/p256.der"),
            ),
            MdocIssuerAuthenticationSuite::Es384P384 => (
                CoseSignatureAlgorithm::Es384,
                48,
                5,
                include_bytes!("fixtures/issuer_suites/p384.der"),
            ),
            MdocIssuerAuthenticationSuite::Es512P521 => (
                CoseSignatureAlgorithm::Es512,
                66,
                7,
                include_bytes!("fixtures/issuer_suites/p521.der"),
            ),
            _ => unreachable!("closed public fixture set"),
        };
        let mut private = Zeroizing::new(vec![0; width]);
        *private.last_mut().unwrap() = scalar;
        let public = certificate_subject_public_key_info(leaf)
            .unwrap()
            .public_key
            .into_zeroizing();
        let certificates = Zeroizing::new(vec![leaf.to_vec()]);
        let signer = CoseX5ChainIssuerAuthSigner {
            algorithm: registration,
            private_key: &private,
            kid: None,
            x5chain_der: &certificates,
        };
        let device =
            certificate_subject_public_key_info(include_bytes!("fixtures/issuer_suites/p256.der"))
                .unwrap();
        let device = device.public_key.into_zeroizing();
        let config = MdocIssueConfig::new(
            "example.mdoc",
            ValidityInfo {
                signed: NOW - 100,
                valid_from: NOW - 100,
                valid_until: NOW + 100,
                expected_update: None,
            },
            cose_key_to_vec(
                &cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &device)
                    .unwrap(),
            )
            .unwrap()
            .to_vec(),
        );
        let (document, _) = build_mso_mdoc(
            &config,
            &[MdocElement {
                namespace: "example".into(),
                element_identifier: "synthetic".into(),
                element_value_cbor: vec![0xf5],
                random: Vec::new(),
            }],
            &signer,
        )
        .unwrap();
        Self {
            suite,
            registration,
            private,
            public,
            certificates,
            document,
        }
    }

    fn resolve(
        &self,
        suite: MdocIssuerAuthenticationSuite,
        certificates: &[Vec<u8>],
        signed: u64,
    ) -> MdocIssuerCertificatePathValidation {
        assert_eq!(suite, self.suite);
        assert_eq!(certificates, self.certificates.as_slice());
        assert_eq!(signed, NOW - 100);
        let root = parse_cert_der(ROOT).unwrap();
        let leaf = parse_cert_der(certificates.first().unwrap()).unwrap();
        assert!(!leaf.basic_constraints.as_ref().unwrap().ca);
        let result = MdocIssuerCertificatePathValidation {
            suite: suite.into(),
            public_key_sec1: self.public.to_vec().into(),
            not_before_unix: u64::try_from(leaf.not_before.unix_timestamp()).unwrap(),
            not_after_unix: u64::try_from(leaf.not_after.unix_timestamp()).unwrap(),
            iaca_not_before_unix: u64::try_from(root.not_before.unix_timestamp()).unwrap(),
            iaca_not_after_unix: u64::try_from(root.not_after.unix_timestamp()).unwrap(),
        };
        assert_eq!(
            verify_chain_signatures_pure_rust(&X509Chain {
                certs: vec![leaf, root]
            }),
            Ok(())
        );
        result
    }

    fn verify(&self) -> Result<reallyme_mdoc::VerifiedMdoc, MdocEnvelopeError> {
        verify_issuer_signed_mdoc_with_x5chain_policy(
            &self.document,
            MdocValidationProfile::default(),
            &policy(SUITES),
            |suite, certificates, signed| Some(self.resolve(suite, certificates, signed)),
            NOW,
        )
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_issuer_suites_verify_complete_documents_and_preserve_mso_bytes() {
    for suite in SUITES {
        let fixture = Fixture::new(*suite);
        for profile in [
            MdocValidationProfile::Iso18013_5_2021,
            MdocValidationProfile::Edition2Draft,
        ] {
            let receipt = validate_x5chain_issuer_auth_with_policy(
                &fixture.document.issuer_signed.issuer_auth,
                profile,
                &policy(&[*suite]),
                |suite, certificates, signed| Some(fixture.resolve(suite, certificates, signed)),
            )
            .unwrap();
            assert_eq!(receipt.suite.as_known(), Some(*suite));
            let verified = fixture.verify().unwrap();
            assert_eq!(verified.signed_mso_cbor(), receipt.payload.as_slice());
            assert_eq!(verified.doc_type(), "example.mdoc");
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_policy_and_esp_substitution_never_reach_the_trust_resolver() {
    for suite in SUITES {
        let mut fixture = Fixture::new(*suite);
        let mut invalid = vec![
            policy(&[]),
            policy(&[*suite, *suite]),
            policy(&[MdocIssuerAuthenticationSuite::Unspecified]),
        ];
        let mut unknown = policy(&[*suite]);
        unknown.allowed_suites.clear();
        unknown.allowed_suites.push(buffa::EnumValue::Unknown(999));
        invalid.push(unknown);
        for selected in invalid {
            assert!(
                ((validate_x5chain_issuer_auth_with_policy(
                    &fixture.document.issuer_signed.issuer_auth,
                    MdocValidationProfile::default(),
                    &selected,
                    |_, _, _| { panic!("invalid policy reached trust resolver") },
                ))
                .err()
                .map(IdentityReason::from)
                    == Some(IdentityReason::from(
                        MdocEnvelopeError::UnsupportedOperation
                    )))
            );
        }
        let payload = fixture.verify().unwrap();
        let esp = match fixture.registration {
            CoseSignatureAlgorithm::Es256 => CoseSignatureAlgorithm::Esp256,
            CoseSignatureAlgorithm::Es384 => CoseSignatureAlgorithm::Esp384,
            CoseSignatureAlgorithm::Es512 => CoseSignatureAlgorithm::Esp512,
            _ => unreachable!("fixture suite"),
        };
        fixture.document.issuer_signed.issuer_auth = CoseX5ChainIssuerAuthSigner {
            algorithm: esp,
            private_key: &fixture.private,
            kid: None,
            x5chain_der: &fixture.certificates,
        }
        .sign_issuer_auth(payload.signed_mso_cbor())
        .unwrap();
        assert!(
            ((validate_x5chain_issuer_auth_with_policy(
                &fixture.document.issuer_signed.issuer_auth,
                MdocValidationProfile::default(),
                &policy(SUITES),
                |_, _, _| { panic!("ESP substitution reached trust resolver") },
            ))
            .err()
            .map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resolver_suite_key_and_time_mismatches_fail_closed() {
    for suite in SUITES {
        let fixture = Fixture::new(*suite);
        for case in 0..5 {
            let result = verify_issuer_signed_mdoc_with_x5chain_policy(
                &fixture.document,
                MdocValidationProfile::default(),
                &policy(SUITES),
                |suite, certificates, signed| {
                    let mut receipt = fixture.resolve(suite, certificates, signed);
                    match case {
                        0 => receipt.suite = MdocIssuerAuthenticationSuite::Unspecified.into(),
                        1 => receipt.public_key_sec1 = vec![4; 65].into(),
                        2 => receipt.not_before_unix = NOW,
                        3 => receipt.iaca_not_after_unix = NOW - 1,
                        _ => receipt.not_after_unix = receipt.not_before_unix - 1,
                    }
                    Some(receipt)
                },
                NOW,
            );
            assert!(
                ((result).err().map(IdentityReason::from)
                    == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_document_and_disclosed_item_tampering_fails_for_each_suite() {
    for suite in SUITES {
        let mut fixture = Fixture::new(*suite);
        *fixture
            .document
            .issuer_signed
            .issuer_auth
            .last_mut()
            .unwrap() ^= 1;
        assert!(
            ((fixture.verify()).err().map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
        );
        *fixture
            .document
            .issuer_signed
            .issuer_auth
            .last_mut()
            .unwrap() ^= 1;
        let item = fixture
            .document
            .issuer_signed
            .name_spaces
            .as_mut()
            .unwrap()
            .get_mut("example")
            .unwrap()
            .first_mut()
            .unwrap();
        let mut original = item.encoded_cbor().unwrap();
        *original.last_mut().unwrap() ^= 1;
        *item = reallyme_mdoc::IssuerSignedItemBytes::from_received_cbor(&original).unwrap();
        assert!(
            ((fixture.verify()).err().map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidDigest)))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn original_leaf_curve_and_key_binding_survive_unprotected_chain_substitution() {
    use ciborium::value::Value;

    let alternates: &[&[u8]] = &[
        include_bytes!("fixtures/issuer_suites/p256-alternate.der"),
        include_bytes!("fixtures/issuer_suites/p384-alternate.der"),
        include_bytes!("fixtures/issuer_suites/p521-alternate.der"),
    ];
    for (index, suite) in SUITES.iter().enumerate() {
        let fixture = Fixture::new(*suite);
        let other = Fixture::new(
            *SUITES
                .get(index.checked_add(1).unwrap() % SUITES.len())
                .unwrap(),
        );
        for substituted in [
            *alternates.get(index).unwrap(),
            other.certificates.first().unwrap().as_slice(),
        ] {
            // x5chain is intentionally unprotected in the ISO 2021 profile.
            // Change discovery data without changing the valid COSE signature.
            let mut envelope: Value =
                ciborium::de::from_reader(fixture.document.issuer_signed.issuer_auth.as_slice())
                    .unwrap();
            let Value::Array(fields) = &mut envelope else {
                unreachable!("untagged fixture")
            };
            let Value::Map(headers) = fields.get_mut(1).unwrap() else {
                unreachable!("header map")
            };
            let (_, certificate) = headers
                .iter_mut()
                .find(|(label, _)| *label == Value::Integer(33.into()))
                .unwrap();
            *certificate = Value::Bytes(substituted.to_vec());
            let mut encoded = Vec::new();
            ciborium::ser::into_writer(&envelope, &mut encoded).unwrap();
            let result = validate_x5chain_issuer_auth_with_policy(
                &encoded,
                MdocValidationProfile::default(),
                &policy(SUITES),
                |requested, _, signed| {
                    assert_eq!(requested, *suite);
                    // Deliberately emulate a resolver binding bug. The original
                    // trusted key would verify this signature, so SSI must also
                    // enforce its association with the actually received leaf.
                    Some(fixture.resolve(requested, &fixture.certificates, signed))
                },
            );
            assert!(
                ((result).err().map(IdentityReason::from)
                    == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wider_issuer_suites_retain_draft_rfu_and_future_minor_mso_bytes() {
    use ciborium::value::Value;

    for suite in SUITES {
        let mut fixture = Fixture::new(*suite);
        let verified = fixture.verify().unwrap();
        let Value::Tag(24, body) =
            ciborium::de::from_reader::<Value, _>(verified.signed_mso_cbor()).unwrap()
        else {
            unreachable!("encoded MSO wrapper")
        };
        let Value::Bytes(inner) = *body else {
            unreachable!("encoded MSO bytes")
        };
        let mut mso: Value = ciborium::de::from_reader(inner.as_slice()).unwrap();
        let Value::Map(fields) = &mut mso else {
            unreachable!("MSO map")
        };
        let (_, version) = fields
            .iter_mut()
            .find(|(key, _)| *key == Value::Text("version".into()))
            .unwrap();
        *version = Value::Text("1.77".into());
        fields.push((Value::Text("future".into()), Value::Bool(true)));
        let mut encoded_mso = Vec::new();
        ciborium::ser::into_writer(&mso, &mut encoded_mso).unwrap();
        let mut payload = Vec::new();
        ciborium::ser::into_writer(
            &Value::Tag(24, Box::new(Value::Bytes(encoded_mso))),
            &mut payload,
        )
        .unwrap();
        fixture.document.issuer_signed.issuer_auth = CoseX5ChainIssuerAuthSigner {
            algorithm: fixture.registration,
            private_key: &fixture.private,
            kid: None,
            x5chain_der: &fixture.certificates,
        }
        .sign_issuer_auth(&payload)
        .unwrap();
        let verified = verify_issuer_signed_mdoc_with_x5chain_policy(
            &fixture.document,
            MdocValidationProfile::Edition2Draft,
            &policy(SUITES),
            |suite, certificates, signed| Some(fixture.resolve(suite, certificates, signed)),
            NOW,
        )
        .unwrap();
        assert_eq!(verified.signed_mso_cbor(), payload);
        assert_eq!(verified.mobile_security_object().version, "1.77");
        assert!(fixture.verify().is_err());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[path = "support/issuer_suite_cleanup.rs"]
mod cleanup;
