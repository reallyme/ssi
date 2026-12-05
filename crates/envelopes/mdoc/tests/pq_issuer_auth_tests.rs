// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "mdoc-crypto")]
#![allow(clippy::expect_used)]
//! Certificate-backed RFC 9964 IssuerAuth and DeviceAuth.

use envelopes_x509::{
    certificate_subject_public_key_info, parse_cert_der, verify_chain_signatures_pure_rust,
    X509Chain,
};
use reallyme_cose::{
    cose_key_from_signature_private_bytes, cose_key_from_signature_public_bytes, cose_key_to_vec,
    CoseError, CoseSignatureAlgorithm,
};
use reallyme_crypto::{
    core::Algorithm,
    dispatch::{derive_keypair, generate_keypair},
};
use reallyme_mdoc::{
    build_device_authentication_cbor, build_mdoc_device_response_cbor, build_mso_mdoc,
    validate_device_auth, validate_ml_dsa_x5chain_issuer_auth,
    verify_issuer_signed_mdoc_with_ml_dsa, verify_mdoc_device_response_with_ml_dsa,
    verify_mdoc_device_response_with_ml_dsa_87, verify_mdoc_device_response_with_x5chain,
    BuildMdocDeviceResponseInput, CoseDeviceAuthSigner, CoseX5ChainIssuerAuthSigner,
    DeviceAuthSigner, DeviceAuthenticationInput, DeviceAuthenticationValidationInput,
    IssuerAuthSigner, MdocCertificatePathValidation, MdocElement, MdocEnvelopeError,
    MdocInvalidInputReason, MdocIssueConfig, MdocMlDsa87IssuerCertificatePathValidation,
    MdocValidationProfile, ValidityInfo,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use std::cell::Cell;

const NOW: u64 = 1_800_000_200;
const ISSUER_SEED: [u8; 32] = [0x1b; 32];
const LEAF: &[u8] = include_bytes!("fixtures/issuer_suites/ml-dsa-87.der");
const ROOT: &[u8] = include_bytes!("fixtures/issuer_suites/ml-dsa-root.der");
const IACA: &[u8] = include_bytes!("fixtures/issuer_suites/iaca.der");
const LEAF_44: &[u8] = include_bytes!("fixtures/issuer_suites/ml-dsa-44.der");
const LEAF_65: &[u8] = include_bytes!("fixtures/issuer_suites/ml-dsa-65.der");
const TRANSCRIPT: &[u8] = &[0x83, 0xf6, 0xf6, 0xf6];
const OTHER_TRANSCRIPT: &[u8] = &[0x83, 0xf6, 0xf6, 0xf5];
const DOC_TYPE: &str = "me.really.test-mdoc.1";
const SIGNED_AT: u64 = NOW - 20;
const DEVICE_SEED: [u8; 32] = [0x60; 32];

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn ml_dsa_87_presentation_authenticates_issuer_path_and_device_binding() {
    let (device_public, device_private) = generate_keypair(Algorithm::MlDsa87).expect("device key");
    let key = cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::MlDsa87, &device_public)
        .expect("RFC 9964 COSE key");
    let config = MdocIssueConfig::new(
        "me.really.test-mdoc.1",
        ValidityInfo {
            signed: NOW - 20,
            valid_from: NOW - 20,
            valid_until: NOW + 300,
            expected_update: None,
        },
        cose_key_to_vec(&key).expect("COSE_Key").to_vec(),
    );
    let items = [MdocElement {
        namespace: "test.example".to_owned(),
        element_identifier: "synthetic".to_owned(),
        element_value_cbor: vec![0xf5],
        random: Vec::new(),
    }];
    let chain = [LEAF.to_vec()];
    let signer = |key| CoseX5ChainIssuerAuthSigner {
        algorithm: CoseSignatureAlgorithm::MlDsa87,
        private_key: key,
        kid: None,
        x5chain_der: &chain,
    };
    assert!(build_mso_mdoc(&config, &items, &signer(&[0x2e; 32])).is_err());
    let (document, _) = build_mso_mdoc(&config, &items, &signer(&ISSUER_SEED)).expect("issuerAuth");
    let response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed: document,
            session_transcript_cbor: TRANSCRIPT.to_vec(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &CoseDeviceAuthSigner {
            alg: Algorithm::MlDsa87,
            private_key: &device_private,
            kid: None,
        },
    )
    .expect("deviceAuth");
    let verified = verify_mdoc_device_response_with_ml_dsa_87(&response, resolve, TRANSCRIPT, NOW)
        .expect("verified response");
    assert_eq!(verified.verified_documents().len(), 1);
    assert!(
        verify_mdoc_device_response_with_x5chain(&response, |_, _| None, TRANSCRIPT, NOW).is_err()
    );
    assert!(verify_mdoc_device_response_with_ml_dsa_87(
        &response,
        resolve,
        &[0x83, 0xf6, 0xf6, 0xf5],
        NOW,
    )
    .is_err());
    assert!(verify_mdoc_device_response_with_ml_dsa_87(
        &response,
        |chain, time| {
            let mut resolved = resolve(chain, time)?;
            resolved.public_key_raw = vec![0x42; 2_592].into();
            Some(resolved)
        },
        TRANSCRIPT,
        NOW,
    )
    .is_err());
    assert!(
        verify_mdoc_device_response_with_ml_dsa_87(&response, |_, _| None, TRANSCRIPT, NOW,)
            .is_err()
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn each_explicit_ml_dsa_suite_authenticates_an_mso_and_device_response() {
    for (suite, issuer_seed, leaf, root, alternate_leaf) in [
        (
            CoseSignatureAlgorithm::MlDsa44,
            [44; 32],
            LEAF_44,
            IACA,
            LEAF_65,
        ),
        (
            CoseSignatureAlgorithm::MlDsa65,
            [65; 32],
            LEAF_65,
            IACA,
            LEAF_44,
        ),
        (
            CoseSignatureAlgorithm::MlDsa87,
            ISSUER_SEED,
            LEAF,
            ROOT,
            LEAF_65,
        ),
    ] {
        let algorithm = suite.crypto_algorithm().expect("suite primitive");
        let (device_public, device_private) =
            derive_keypair(algorithm, &DEVICE_SEED).expect("device key");
        let device_key =
            cose_key_from_signature_public_bytes(suite, &device_public).expect("public AKP");
        let key = cose_key_to_vec(&device_key).expect("encoded public AKP");
        let cfg = config(key.to_vec());
        let chain = [leaf.to_vec()];
        let signer = CoseX5ChainIssuerAuthSigner {
            algorithm: suite,
            private_key: &issuer_seed,
            kid: None,
            x5chain_der: &chain,
        };
        let (document, _) = build_mso_mdoc(&cfg, &elements(), &signer).expect("issue mdoc");
        let auth = &document.issuer_signed.issuer_auth;
        let profile = MdocValidationProfile::default();
        let unexpected_resolution = Cell::new(false);
        let reject = |_: &[Vec<u8>], _| {
            unexpected_resolution.set(true);
            None
        };
        let resolve = |chain: &[Vec<u8>], signed| resolve_path(chain, signed, leaf, root);
        verify_issuer_signed_mdoc_with_ml_dsa(&document, suite, resolve, NOW)
            .expect("verified issuance receipt");
        let validated = validate_ml_dsa_x5chain_issuer_auth(auth, profile, suite, resolve)
            .expect("issuer auth");
        for (candidate, seed) in [(alternate_leaf, &issuer_seed), (leaf, &DEVICE_SEED)] {
            let candidate_chain = [candidate.to_vec()];
            let wrong_signer = CoseX5ChainIssuerAuthSigner {
                x5chain_der: &candidate_chain,
                private_key: seed,
                ..signer
            };
            assert_eq!(
                wrong_signer.sign_issuer_auth(&validated.payload).err(),
                Some(MdocEnvelopeError::Signing)
            );
        }
        assert_eq!(
            validate_ml_dsa_x5chain_issuer_auth(
                auth,
                profile,
                CoseSignatureAlgorithm::Esp384,
                reject
            )
            .err(),
            Some(MdocEnvelopeError::UnsupportedOperation),
        );
        assert_eq!(
            validate_ml_dsa_x5chain_issuer_auth(auth, profile, other_suite(suite), reject)
                .err()
                .map(IdentityCoreErrorReason::from),
            Some(IdentityCoreErrorReason::from(
                MdocEnvelopeError::InvalidSignature
            )),
        );

        let response = build_mdoc_device_response_cbor(
            BuildMdocDeviceResponseInput {
                issuer_signed: document,
                session_transcript_cbor: TRANSCRIPT.to_vec(),
                device_name_spaces_cbor: None,
                issuer_namespaces: None,
            },
            &CoseDeviceAuthSigner {
                alg: algorithm,
                private_key: &device_private,
                kid: None,
            },
        )
        .expect("present mdoc");
        assert_eq!(
            verify_mdoc_device_response_with_ml_dsa(&response, suite, resolve, TRANSCRIPT, NOW)
                .expect("verified presentation")
                .verified_documents()
                .len(),
            1,
        );
        assert_eq!(
            verify_mdoc_device_response_with_ml_dsa(
                &response,
                suite,
                resolve,
                OTHER_TRANSCRIPT,
                NOW
            )
            .err(),
            Some(MdocEnvelopeError::InvalidDeviceSignature),
        );
        assert_eq!(
            verify_mdoc_device_response_with_x5chain(&response, reject, TRANSCRIPT, NOW)
                .err()
                .map(IdentityCoreErrorReason::from),
            Some(IdentityCoreErrorReason::from(
                MdocEnvelopeError::InvalidSignature
            )),
        );
        assert!(!unexpected_resolution.get());
        assert_eq!(
            verify_mdoc_device_response_with_ml_dsa(
                &response,
                suite,
                |chain, time| {
                    let mut trusted = resolve(chain, time)?;
                    trusted.public_key = zeroize::Zeroizing::new(device_public.clone());
                    Some(trusted)
                },
                TRANSCRIPT,
                NOW,
            )
            .err()
            .map(IdentityCoreErrorReason::from),
            Some(IdentityCoreErrorReason::from(
                MdocEnvelopeError::InvalidSignature
            )),
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn device_auth_rejects_private_algorithm_less_and_mismatched_akp_keys() {
    let namespaces = &[0xa0];
    let payload = build_device_authentication_cbor(&DeviceAuthenticationInput {
        session_transcript_cbor: TRANSCRIPT,
        doc_type: DOC_TYPE,
        device_name_spaces_cbor: namespaces,
    })
    .expect("device authentication bytes");
    for suite in [
        CoseSignatureAlgorithm::MlDsa44,
        CoseSignatureAlgorithm::MlDsa65,
        CoseSignatureAlgorithm::MlDsa87,
    ] {
        let algorithm = suite.crypto_algorithm().expect("suite primitive");
        let (public, private) = derive_keypair(algorithm, &DEVICE_SEED).expect("device key");
        let signed = CoseDeviceAuthSigner {
            alg: algorithm,
            private_key: &private,
            kid: None,
        }
        .sign_device_auth(&payload)
        .expect("detached DeviceAuth");
        let verify = |key: &[u8]| {
            validate_device_auth(&DeviceAuthenticationValidationInput {
                device_auth: &signed,
                device_key_cose_key_cbor: key,
                expected_session_transcript_cbor: TRANSCRIPT,
                doc_type: DOC_TYPE,
                device_name_spaces_cbor: namespaces,
            })
        };
        let private_akp = cose_key_from_signature_private_bytes(suite, &private, Some(&public))
            .expect("private AKP");
        let private_akp = cose_key_to_vec(&private_akp).expect("encoded private AKP");
        let invalid =
            MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceAuthentication);
        assert_eq!(verify(&private_akp).err(), Some(invalid));
        assert_eq!(
            build_mso_mdoc(
                &config(private_akp.to_vec()),
                &elements(),
                &CoseX5ChainIssuerAuthSigner {
                    algorithm: suite,
                    private_key: &[],
                    kid: None,
                    x5chain_der: &[]
                },
            )
            .err(),
            Some(invalid),
        );

        let key_with_alg = |declared, bytes: &[u8]| {
            let mut fields = vec![(
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Integer(7.into()),
            )];
            if let Some(declared) = declared {
                fields.push((
                    ciborium::Value::Integer(3.into()),
                    ciborium::Value::Integer(declared),
                ));
            }
            fields.push((
                ciborium::Value::Integer((-1).into()),
                ciborium::Value::Bytes(bytes.to_vec()),
            ));
            let mut encoded = Vec::new();
            ciborium::into_writer(&ciborium::Value::Map(fields), &mut encoded)
                .expect("fixture encoding");
            encoded
        };
        let key_len = public.len();
        let invalid_keys = [
            (key_with_alg(None, &public), CoseError::UnsupportedAlgorithm),
            (
                key_with_alg(
                    Some(suite.identifier().into()),
                    public
                        .get(..key_len.checked_sub(1).expect("nonempty key"))
                        .expect("short key fixture"),
                ),
                CoseError::InvalidKeyMaterial,
            ),
            (
                key_with_alg(Some(other_suite(suite).identifier().into()), &public),
                CoseError::InvalidKeyMaterial,
            ),
        ];
        for (key, error) in invalid_keys {
            assert_eq!(
                verify(&key).err(),
                Some(MdocEnvelopeError::Upstream(UpstreamFailure::cose(
                    error.reason(),
                    invalid.into(),
                )))
            );
        }
        let other = other_suite(suite);
        let (other_public, _) =
            derive_keypair(other.crypto_algorithm().expect("other suite"), &DEVICE_SEED)
                .expect("other key");
        let key =
            cose_key_from_signature_public_bytes(other, &other_public).expect("other public AKP");
        assert_eq!(
            verify(&cose_key_to_vec(&key).expect("encoded public AKP")).err(),
            Some(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::DeviceKeyAlgorithmMismatch
            )),
        );
    }
}

fn other_suite(suite: CoseSignatureAlgorithm) -> CoseSignatureAlgorithm {
    if suite == CoseSignatureAlgorithm::MlDsa44 {
        CoseSignatureAlgorithm::MlDsa65
    } else {
        CoseSignatureAlgorithm::MlDsa44
    }
}

fn config(encoded_key: Vec<u8>) -> MdocIssueConfig {
    MdocIssueConfig::new(
        DOC_TYPE,
        ValidityInfo {
            signed: SIGNED_AT,
            valid_from: SIGNED_AT,
            valid_until: NOW + 300,
            expected_update: None,
        },
        encoded_key,
    )
}

fn elements() -> [MdocElement; 1] {
    [MdocElement {
        namespace: "test.example".to_owned(),
        element_identifier: "synthetic".to_owned(),
        element_value_cbor: vec![0xf5],
        random: Vec::new(),
    }]
}

fn resolve_path(
    chain: &[Vec<u8>],
    signed: u64,
    leaf: &[u8],
    root: &[u8],
) -> Option<MdocCertificatePathValidation> {
    assert_eq!(signed, SIGNED_AT);
    let [presented_leaf] = chain else { return None };
    if presented_leaf != leaf {
        return None;
    }
    let root = parse_cert_der(root).ok()?;
    let certificate = parse_cert_der(leaf).ok()?;
    let result = MdocCertificatePathValidation {
        public_key: certificate_subject_public_key_info(leaf)
            .ok()?
            .public_key
            .into_zeroizing(),
        not_before_unix: u64::try_from(certificate.not_before.unix_timestamp()).ok()?,
        not_after_unix: u64::try_from(certificate.not_after.unix_timestamp()).ok()?,
        iaca_not_before_unix: u64::try_from(root.not_before.unix_timestamp()).ok()?,
        iaca_not_after_unix: u64::try_from(root.not_after.unix_timestamp()).ok()?,
    };
    verify_chain_signatures_pure_rust(&X509Chain {
        certs: vec![certificate, root],
    })
    .ok()?;
    Some(result)
}

fn resolve(chain: &[Vec<u8>], signed: u64) -> Option<MdocMlDsa87IssuerCertificatePathValidation> {
    assert_eq!(signed, NOW - 20);
    let [leaf] = chain else {
        return None;
    };
    assert_eq!(leaf.as_slice(), LEAF);
    let root = parse_cert_der(ROOT).ok()?;
    let certificate = parse_cert_der(leaf).ok()?;
    let path = MdocMlDsa87IssuerCertificatePathValidation {
        public_key_raw: certificate_subject_public_key_info(leaf).ok()?.public_key,
        not_before_unix: u64::try_from(certificate.not_before.unix_timestamp()).ok()?,
        not_after_unix: u64::try_from(certificate.not_after.unix_timestamp()).ok()?,
        issuing_path_not_before_unix: u64::try_from(root.not_before.unix_timestamp()).ok()?,
        issuing_path_not_after_unix: u64::try_from(root.not_after.unix_timestamp()).ok()?,
    };
    verify_chain_signatures_pure_rust(&X509Chain {
        certs: vec![certificate, root],
    })
    .ok()?;
    Some(path)
}
