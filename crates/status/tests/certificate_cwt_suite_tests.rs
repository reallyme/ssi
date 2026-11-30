// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(missing_docs, clippy::unwrap_used)]

#[path = "certificate_cwt/suite_support.rs"]
mod support;

use reallyme_cose::containers::{CryptoVerificationKey, SignatureSuite};
use reallyme_cose::iso18013::Iso18013SignatureCurve;
use reallyme_cose::{CoseError, CoseSignatureAlgorithm};
use reallyme_credential_status::{
    verify_identifier_list_cwt_with_x5chain_and_suite, verify_token_status_list_cwt_with_x5chain,
    verify_token_status_list_cwt_with_x5chain_and_suite, RetrievedStatusCwt, RevocationStatus,
    TokenStatusListError, TokenStatusListFreshnessPolicy, TokenStatusListInvalidReason,
    MAX_TOKEN_STATUS_CWT_BYTES,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::upstream_failure::StackErrorSource;
use support::{lanes, TrustFixture, IDENTIFIER_URI, NOW, STATUS_URI};
use zeroize::Zeroizing;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independent_nist_cwts_authenticate_both_revocation_mechanisms() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        for (token, expected) in [
            (lane.active, RevocationStatus::Active),
            (lane.revoked, RevocationStatus::Revoked),
        ] {
            let token = Zeroizing::new(token.to_vec());
            let verified = validator.status(&lane, &token).unwrap();
            assert_eq!(verified.revocation_status(1), Ok(expected));
        }
        for (token, expected) in [
            (lane.identifier_active, RevocationStatus::Active),
            (lane.identifier_revoked, RevocationStatus::Revoked),
        ] {
            let token = Zeroizing::new(token.to_vec());
            let verified = validator.identifiers(&lane, &token).unwrap();
            assert_eq!(verified.status(&[7]), Ok(expected));
            assert_eq!(verified.status(&[9]), Ok(RevocationStatus::Active));
        }
        assert_eq!(validator.calls.get(), 4);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independently_signed_identifier_extensions_and_invalid_metadata_are_distinct() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        let verified = validator.identifiers(&lane, lane.extensions).unwrap();
        assert_eq!(verified.status(&[7]), Ok(RevocationStatus::Active));
        let failure = validator
            .identifiers(&lane, lane.invalid_metadata)
            .unwrap_err();
        assert_eq!(
            IdentityCoreErrorReason::from(failure),
            IdentityCoreErrorReason::from(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidCwtClaims
            ))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independent_wrong_hash_media_algorithm_and_header_placement_reject() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        for token in lane.negatives {
            let failure = validator.status(&lane, token).unwrap_err();
            assert_eq!(
                IdentityCoreErrorReason::from(failure),
                IdentityCoreErrorReason::from(TokenStatusListError::Authentication)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_suites_reject_wrong_curve_pairs_modern_substitutions_and_keys() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        let wrong_curve = if lane.suite.curve() == Iso18013SignatureCurve::P256 {
            Iso18013SignatureCurve::P384
        } else {
            Iso18013SignatureCurve::P256
        };
        let mismatched = SignatureSuite::new(lane.suite.registration(), wrong_curve).unwrap();
        let modern = [
            (
                CoseSignatureAlgorithm::Es256,
                CoseSignatureAlgorithm::Esp256,
            ),
            (
                CoseSignatureAlgorithm::Es384,
                CoseSignatureAlgorithm::Esp384,
            ),
            (
                CoseSignatureAlgorithm::Es512,
                CoseSignatureAlgorithm::Esp512,
            ),
        ]
        .into_iter()
        .find(|(legacy, _)| *legacy == lane.suite.registration())
        .unwrap()
        .1;
        for suite in [mismatched, SignatureSuite::modern(modern).unwrap()] {
            let failure = verify_token_status_list_cwt_with_x5chain_and_suite(
                lane.active,
                suite,
                &validator,
                STATUS_URI,
                NOW,
                TokenStatusListFreshnessPolicy::default(),
            )
            .unwrap_err();
            assert_eq!(
                failure.upstream_failure().unwrap(),
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    CoseError::UnsupportedAlgorithm.reason(),
                    TokenStatusListError::Authentication.into(),
                )
            );
        }
        assert_eq!(validator.calls.get(), 0);
        let invalid_key = Zeroizing::new(vec![0; 65]);
        assert!(CryptoVerificationKey::new(lane.suite, invalid_key, [0; 32]).is_err());
        let wrong_key = TrustFixture::with_scalar(&lane, 3);
        let failure = wrong_key.status(&lane, lane.active).unwrap_err();
        assert_eq!(
            IdentityCoreErrorReason::from(failure),
            IdentityCoreErrorReason::from(TokenStatusListError::Authentication)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn original_certificate_selection_and_injected_trust_cannot_be_substituted() {
    let cases = lanes();
    for lane in &cases {
        let mut validator = TrustFixture::new(lane);
        validator.reject = true;
        assert!(validator.status(lane, lane.active).is_err());
        validator.reject = false;
        validator.selected = Zeroizing::new(
            cases
                .iter()
                .find(|other| other.suite != lane.suite)
                .unwrap()
                .certificate
                .to_vec(),
        );
        let failure = validator.status(lane, lane.active).unwrap_err();
        assert_eq!(
            failure.upstream_failure().unwrap(),
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                CoseError::from(
                    reallyme_cose::containers::ContainerErrorReason::CertificateMismatch
                )
                .reason(),
                TokenStatusListError::Authentication.into(),
            )
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_tag_attached_content_and_signature_bytes_remain_required() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        let mut tampered = Zeroizing::new(lane.active.to_vec());
        *tampered.last_mut().unwrap() ^= 1;
        assert!(validator.status(&lane, &tampered).is_err());
        let mut trailing = Zeroizing::new(lane.active.to_vec());
        trailing.push(0);
        assert!(validator.status(&lane, &trailing).is_err());
        assert!(validator
            .status(&lane, lane.active.get(1..).unwrap())
            .is_err());
        let mut wrong_tag = Zeroizing::new(lane.active.to_vec());
        *wrong_tag.first_mut().unwrap() = 0xd3;
        assert!(validator.status(&lane, &wrong_tag).is_err());
        let mut nested_tag = Zeroizing::new(vec![0xd2]);
        nested_tag.extend_from_slice(lane.active);
        assert!(validator.status(&lane, &nested_tag).is_err());
        let mut envelope: ciborium::value::Value = ciborium::de::from_reader(lane.active).unwrap();
        if let ciborium::value::Value::Tag(_, value) = &mut envelope {
            *value.as_array_mut().unwrap().get_mut(2).unwrap() = ciborium::value::Value::Null;
        }
        let mut detached = Zeroizing::new(Vec::new());
        ciborium::ser::into_writer(&envelope, &mut *detached).unwrap();
        assert!(validator.status(&lane, &detached).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn excessive_transport_and_unavailable_identifier_input_reject_before_trust() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        let excessive = Zeroizing::new(vec![0; MAX_TOKEN_STATUS_CWT_BYTES.checked_add(1).unwrap()]);
        let error = validator.status(&lane, &excessive).unwrap_err();
        assert!(error.upstream_failure().is_some());
        assert_eq!(
            IdentityCoreErrorReason::from(error),
            IdentityCoreErrorReason::from(TokenStatusListError::Authentication)
        );
        assert_eq!(
            verify_identifier_list_cwt_with_x5chain_and_suite(
                RetrievedStatusCwt::Unavailable,
                lane.suite,
                &validator,
                IDENTIFIER_URI,
                NOW,
                TokenStatusListFreshnessPolicy::default(),
            )
            .unwrap_err(),
            TokenStatusListError::RetrievalUnavailable
        );
        assert_eq!(validator.calls.get(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn suite_paths_preserve_uri_exclusive_expiry_freshness_and_retrieval_failures() {
    for lane in lanes() {
        let validator = TrustFixture::new(&lane);
        for (uri, now, max_age, expected) in [
            (
                "https://status.example.test/wrong",
                NOW,
                300,
                TokenStatusListError::SubjectMismatch,
            ),
            (
                STATUS_URI,
                1_700_000_051,
                300,
                TokenStatusListError::Expired,
            ),
            (
                STATUS_URI,
                1_700_000_000,
                300,
                TokenStatusListError::NotYetValid,
            ),
            (STATUS_URI, NOW, 1, TokenStatusListError::Stale),
        ] {
            let failure = verify_token_status_list_cwt_with_x5chain_and_suite(
                lane.active,
                lane.suite,
                &validator,
                uri,
                now,
                TokenStatusListFreshnessPolicy {
                    max_age_secs: max_age,
                },
            )
            .unwrap_err();
            assert_eq!(failure, expected);
            let failure = verify_identifier_list_cwt_with_x5chain_and_suite(
                lane.identifier_active,
                lane.suite,
                &validator,
                if uri == STATUS_URI {
                    IDENTIFIER_URI
                } else {
                    uri
                },
                now,
                TokenStatusListFreshnessPolicy {
                    max_age_secs: max_age,
                },
            )
            .unwrap_err();
            assert_eq!(failure, expected);
        }
        assert_eq!(
            verify_token_status_list_cwt_with_x5chain_and_suite(
                RetrievedStatusCwt::Unavailable,
                lane.suite,
                &validator,
                STATUS_URI,
                NOW,
                TokenStatusListFreshnessPolicy::default(),
            )
            .unwrap_err(),
            TokenStatusListError::RetrievalUnavailable
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn generic_exact_algorithm_api_keeps_legacy_wider_curves_disabled() {
    for lane in lanes() {
        let result = verify_token_status_list_cwt_with_x5chain(
            lane.active,
            lane.suite.registration(),
            |_, _| {
                let key = TrustFixture::new(&lane);
                use reallyme_cose::containers::VerificationKey;
                Some(Zeroizing::new(key.key.public_key().to_vec()))
            },
            STATUS_URI,
            NOW,
            TokenStatusListFreshnessPolicy::default(),
        );
        assert_eq!(
            result.is_ok(),
            lane.suite.curve() == Iso18013SignatureCurve::P256
        );
    }
}
