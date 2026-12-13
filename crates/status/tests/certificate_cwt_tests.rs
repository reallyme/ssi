// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "certificate_cwt/identifier_schema.rs"]
mod identifier_schema;
#[path = "certificate_cwt/limits.rs"]
mod limits;
#[path = "certificate_cwt/support.rs"]
mod support;

use ciborium::value::Value;
use reallyme_cose::{
    CoseSign1EncodeOptions, CoseSignatureAlgorithm, CoseType, X5ChainHeaderPlacement,
};
use reallyme_credential_status::{
    verify_identifier_list_cwt_with_x5chain, verify_token_status_list_cwt_with_x5chain,
    RetrievedStatusCwt, RevocationStatus, TokenStatusListError, TokenStatusListFreshnessPolicy,
    TokenStatusListInvalidReason, VerifiedIdentifierList, VerifiedTokenStatusList,
    MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES, MAX_IDENTIFIER_LIST_METADATA_ENTRIES,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use support::{
    bytes, claim, claims, identifiers, integer, metadata, remove, replace, status, text, Fixture,
    IDENTIFIER_TYPE, NOW, STATUS_TYPE, URI,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn invalid_claims() -> TokenStatusListError {
    TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidCwtClaims)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_status_authenticates_path_time_and_binary_indices() {
    let fixture = Fixture::new();
    let token = fixture.sign(&claims(65_533, status(1)), STATUS_TYPE);
    let receipt = fixture.status(&token).unwrap();
    assert_eq!(receipt.revocation_status(0), Ok(RevocationStatus::Active));
    assert_eq!(receipt.revocation_status(1), Ok(RevocationStatus::Revoked));
    assert_eq!(receipt.revocation_status(3), Ok(RevocationStatus::Revoked));
    assert_eq!(
        (receipt.revocation_status(usize::MAX))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIndex
        )))
    );
    assert_eq!(receipt.claims().sub, URI);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_identifier_presence_is_revoked_and_absence_is_active() {
    let fixture = Fixture::new();
    let list = identifiers(vec![
        (Value::Bytes(vec![0, 255, 1]), metadata()),
        (Value::Bytes(vec![1]), Value::Map(Vec::new())),
    ]);
    let token = fixture.sign(&claims(65_530, list), IDENTIFIER_TYPE);
    let receipt = fixture.identifiers(&token).unwrap();
    assert_eq!(receipt.identifier_count(), 2);
    assert_eq!(receipt.status(&[0, 255, 1]), Ok(RevocationStatus::Revoked));
    assert_eq!(receipt.status(&[1]), Ok(RevocationStatus::Revoked));
    assert_eq!(receipt.status(&[0, 255, 2]), Ok(RevocationStatus::Active));
    assert_eq!(
        (receipt.status(&[])).err().map(IdentityReason::from),
        Some(IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIdentifier
        )))
    );
    let empty = fixture.sign(&claims(65_530, identifiers(Vec::new())), IDENTIFIER_TYPE);
    assert_eq!(
        fixture.identifiers(&empty).unwrap().status(&[1]),
        Ok(RevocationStatus::Active)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_requires_tag_protected_chain_exact_algorithm_and_media_type() {
    let fixture = Fixture::new();
    let payload = bytes(&claims(65_533, status(1)));
    let options = [
        fixture.options(STATUS_TYPE).with_tag(false),
        fixture
            .options(STATUS_TYPE)
            .with_x5chain_header_placement(X5ChainHeaderPlacement::Unprotected),
        CoseSign1EncodeOptions::tagged()
            .with_protected_type(CoseType::MediaType(STATUS_TYPE.to_owned().into())),
        fixture.options(IDENTIFIER_TYPE),
        CoseSign1EncodeOptions::tagged().with_x5chain_der(fixture.chain.to_vec()),
    ];
    for options in options {
        let token = fixture.sign_bytes(&payload, options);
        assert!(
            ((fixture.status(&token)).err().map(IdentityReason::from)
                == Some(IdentityReason::from(TokenStatusListError::Authentication)))
        );
    }
    let token = fixture.sign(&claims(65_533, status(1)), STATUS_TYPE);
    assert!(
        ((verify_token_status_list_cwt_with_x5chain(
            &token,
            CoseSignatureAlgorithm::Es384,
            |chain, now| fixture.resolve(chain, now),
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default()
        ))
        .err()
        .map(IdentityReason::from)
            == Some(IdentityReason::from(TokenStatusListError::Authentication)))
    );
    assert_eq!(
        IdentityReason::from(fixture.identifiers(&token).unwrap_err()),
        IdentityReason::from(TokenStatusListError::Authentication)
    );
    let wrong_type = fixture.sign(&claims(65_530, identifiers(Vec::new())), STATUS_TYPE);
    assert!(
        ((fixture.identifiers(&wrong_type))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(TokenStatusListError::Authentication)))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_rejects_untrusted_wrong_key_and_tampered_signatures() {
    let fixture = Fixture::new();
    let token = fixture.sign(&claims(65_533, status(1)), STATUS_TYPE);
    assert!(
        ((verify_token_status_list_cwt_with_x5chain(
            &token,
            CoseSignatureAlgorithm::Es256,
            |_, _| None,
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default()
        ))
        .err()
        .map(IdentityReason::from)
            == Some(IdentityReason::from(
                TokenStatusListError::CertificatePathRejected
            )))
    );
    let mut secret = Zeroizing::new([0; 32]);
    secret[31] = 3;
    let (wrong, _) =
        reallyme_crypto::dispatch::derive_keypair(reallyme_crypto::Algorithm::P256, &*secret)
            .unwrap();
    assert!(
        ((verify_token_status_list_cwt_with_x5chain(
            &token,
            CoseSignatureAlgorithm::Es256,
            |_, _| Some(Zeroizing::new(wrong)),
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default()
        ))
        .err()
        .map(IdentityReason::from)
            == Some(IdentityReason::from(TokenStatusListError::Authentication)))
    );
    let mut tampered = token;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        ((fixture.status(&tampered)).err().map(IdentityReason::from)
            == Some(IdentityReason::from(TokenStatusListError::Authentication)))
    );
    assert!(
        ((fixture.status(&[0xd2, 0x84]))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(TokenStatusListError::Authentication)))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_binds_protected_chain_and_rejects_duplicate_chain_headers() {
    let fixture = Fixture::new();
    let token = fixture.sign(&claims(65_533, status(1)), STATUS_TYPE);
    for duplicate in [false, true] {
        let mut envelope: Value = ciborium::de::from_reader(token.as_slice()).unwrap();
        let body = match &mut envelope {
            Value::Tag(18, body) => body.as_mut(),
            body => body,
        };
        let fields = body.as_array_mut().unwrap();
        let mut protected: Value =
            ciborium::de::from_reader(fields[0].as_bytes().unwrap().as_slice()).unwrap();
        let entries = protected.as_map_mut().unwrap();
        if duplicate {
            let chain = entries
                .iter()
                .find(|(key, _)| *key == integer(33))
                .unwrap()
                .1
                .clone();
            entries.push((integer(33), chain));
        } else {
            let chain = entries
                .iter_mut()
                .find(|(key, _)| *key == integer(33))
                .unwrap()
                .1
                .as_array_mut()
                .unwrap();
            chain[0].as_bytes_mut().unwrap()[0] ^= 1;
        }
        fields[0] = Value::Bytes(bytes(&protected).to_vec());
        let changed = bytes(&envelope);
        let calls = std::cell::Cell::new(0);
        assert!(
            ((verify_token_status_list_cwt_with_x5chain(
                &changed,
                CoseSignatureAlgorithm::Es256,
                |_, _| {
                    calls.set(calls.get() + 1);
                    Some(Zeroizing::new(fixture.public.to_vec()))
                },
                URI,
                NOW,
                TokenStatusListFreshnessPolicy::default()
            ))
            .err()
            .map(IdentityReason::from)
                == Some(IdentityReason::from(TokenStatusListError::Authentication)))
        );
        assert_eq!(calls.get(), usize::from(!duplicate));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_distinguishes_retrieval_expiry_staleness_and_future_issuance() {
    let fixture = Fixture::new();
    let calls = std::cell::Cell::new(0);
    assert!(
        ((verify_token_status_list_cwt_with_x5chain(
            RetrievedStatusCwt::Unavailable,
            CoseSignatureAlgorithm::Es256,
            |_, _| {
                calls.set(calls.get() + 1);
                None
            },
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default()
        ))
        .err()
        .map(IdentityReason::from)
            == Some(IdentityReason::from(
                TokenStatusListError::RetrievalUnavailable
            )))
    );
    assert!(
        ((verify_identifier_list_cwt_with_x5chain(
            RetrievedStatusCwt::Unavailable,
            CoseSignatureAlgorithm::Es256,
            |_, _| None,
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default()
        ))
        .err()
        .map(IdentityReason::from)
            == Some(IdentityReason::from(
                TokenStatusListError::RetrievalUnavailable
            )))
    );
    assert_eq!(calls.get(), 0);
    for (label, value, error) in [
        (4, integer(NOW), TokenStatusListError::Expired),
        (65_534, integer(100), TokenStatusListError::Stale),
        (6, integer(NOW + 1), TokenStatusListError::NotYetValid),
    ] {
        for (list_label, list, media) in [
            (65_533, status(1), STATUS_TYPE),
            (65_530, identifiers(Vec::new()), IDENTIFIER_TYPE),
        ] {
            let mut payload = claims(list_label, list);
            replace(&mut payload, label, value.clone());
            let token = fixture.sign(&payload, media);
            if list_label == 65_533 {
                assert_eq!(fixture.status(&token).unwrap_err(), error);
            } else {
                assert_eq!(fixture.identifiers(&token).unwrap_err(), error);
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_requires_subject_iat_exp_and_valid_ttl() {
    let fixture = Fixture::new();
    for label in [2, 6, 4] {
        let mut payload = claims(65_533, status(1));
        remove(&mut payload, label);
        assert_eq!(
            IdentityReason::from(
                fixture
                    .status(&fixture.sign(&payload, STATUS_TYPE))
                    .unwrap_err()
            ),
            IdentityReason::from(invalid_claims())
        );
    }
    for (label, value, expected) in [
        (
            2,
            text("https://wrong.example/list"),
            TokenStatusListError::SubjectMismatch,
        ),
        (
            2,
            text("relative"),
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidUri),
        ),
        (6, Value::Bool(true), invalid_claims()),
        (4, text("not a NumericDate"), invalid_claims()),
        (
            4,
            integer(NOW - 100),
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidTimeClaims),
        ),
        (
            65_534,
            integer(0),
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidTimeClaims),
        ),
    ] {
        let mut payload = claims(65_533, status(1));
        replace(&mut payload, label, value);
        assert_eq!(
            fixture
                .status(&fixture.sign(&payload, STATUS_TYPE))
                .unwrap_err(),
            expected
        );
    }
    let mut payload = claims(65_533, status(1));
    remove(&mut payload, 65_534);
    fixture
        .status(&fixture.sign(&payload, STATUS_TYPE))
        .unwrap();
    let mut payload = claims(65_533, status(1));
    replace(&mut payload, 6, integer(u64::MAX - 1));
    replace(&mut payload, 4, integer(u64::MAX));
    replace(&mut payload, 65_534, integer(2));
    let token = fixture.sign(&payload, STATUS_TYPE);
    assert!(
        ((verify_token_status_list_cwt_with_x5chain(
            &token,
            CoseSignatureAlgorithm::Es256,
            |_, _| Some(Zeroizing::new(fixture.public.to_vec())),
            URI,
            u64::MAX - 1,
            TokenStatusListFreshnessPolicy::default()
        ))
        .err()
        .map(IdentityReason::from)
            == Some(IdentityReason::from(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidTimeClaims
            ))))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_rejects_ambiguous_lists_duplicates_and_non_binary_status() {
    let fixture = Fixture::new();
    for width in [0, 2, 4, 8, 9] {
        let token = fixture.sign(&claims(65_533, status(width)), STATUS_TYPE);
        assert_eq!(
            IdentityReason::from(fixture.status(&token).unwrap_err()),
            IdentityReason::from(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidBits
            ))
        );
    }
    let mut both = claims(65_530, identifiers(Vec::new()));
    both.as_map_mut().unwrap().push(claim(65_533, status(1)));
    assert_eq!(
        IdentityReason::from(
            fixture
                .identifiers(&fixture.sign(&both, IDENTIFIER_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid_claims())
    );
    assert_eq!(
        IdentityReason::from(
            fixture
                .status(&fixture.sign(&both, STATUS_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid_claims())
    );
    let mut duplicate = claims(65_533, status(1));
    duplicate
        .as_map_mut()
        .unwrap()
        .push(claim(4, integer(NOW + 1000)));
    assert_eq!(
        IdentityReason::from(
            fixture
                .status(&fixture.sign(&duplicate, STATUS_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid_claims())
    );
    let bad_list = Value::Map(vec![
        (text("bits"), integer(1)),
        (text("lst"), text("not bytes")),
    ]);
    assert_eq!(
        IdentityReason::from(
            fixture
                .status(&fixture.sign(&claims(65_533, bad_list), STATUS_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid_claims())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_identifier_map_enforces_key_metadata_and_duplicate_bounds() {
    let fixture = Fixture::new();
    let oversized_metadata = Value::Map(
        (0..=MAX_IDENTIFIER_LIST_METADATA_ENTRIES)
            .map(|i| (integer(u64::try_from(i).unwrap()), Value::Null))
            .collect(),
    );
    for entries in [
        vec![(text("text-key"), metadata())],
        vec![(Value::Bytes(Vec::new()), metadata())],
        vec![(
            Value::Bytes(vec![1; MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES + 1]),
            metadata(),
        )],
        vec![(Value::Bytes(vec![1]), Value::Bool(false))],
        vec![
            (Value::Bytes(vec![1]), metadata()),
            (Value::Bytes(vec![1]), metadata()),
        ],
        vec![(Value::Bytes(vec![1]), oversized_metadata)],
    ] {
        assert_eq!(
            IdentityReason::from(
                fixture
                    .identifiers(
                        &fixture.sign(&claims(65_530, identifiers(entries)), IDENTIFIER_TYPE)
                    )
                    .unwrap_err()
            ),
            IdentityReason::from(invalid_claims())
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_list_receipts_zeroize_and_redact_identifying_data() {
    fn protected<T: ZeroizeOnDrop>() {}
    protected::<VerifiedIdentifierList>();
    protected::<VerifiedTokenStatusList>();
    let fixture = Fixture::new();
    let mut receipt = fixture
        .status(&fixture.sign(&claims(65_533, status(1)), STATUS_TYPE))
        .unwrap();
    assert!(!format!("{receipt:?}").contains("issuer.example"));
    receipt.zeroize();
    assert!(receipt.packed_statuses().is_empty());
    assert!(receipt.claims().sub.is_empty());
    let mut identifiers = fixture
        .identifiers(&fixture.sign(
            &claims(
                65_530,
                identifiers(vec![(Value::Bytes(b"synthetic-id".to_vec()), metadata())]),
            ),
            IDENTIFIER_TYPE,
        ))
        .unwrap();
    let diagnostic = format!("{identifiers:?}");
    assert!(!diagnostic.contains("synthetic-id"));
    assert!(!diagnostic.contains("issuer.example"));
    identifiers.zeroize();
    assert!(identifiers.payload().is_empty());
    assert!(identifiers.subject().is_empty());
    assert_eq!(identifiers.expires_at(), 0);
    assert_eq!(
        (identifiers.status(&[1])).err().map(IdentityReason::from),
        Some(IdentityReason::from(invalid_claims()))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_malformed_payload_retains_the_codec_domain() {
    use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
    use reallyme_ssi_proto::upstream_failure::{CodecErrorReason, UpstreamFailure};

    let fixture = Fixture::new();
    // The signature and certificate callback succeed; the invalid CBOR break
    // byte therefore reaches the shared Codec admission boundary.
    let token = fixture.sign_bytes(&[0xff], fixture.options(STATUS_TYPE));
    let error = fixture.status(&token).err().unwrap();
    let expected: IdentityStackError = UpstreamFailure::codec(
        CodecErrorReason::CODEC_ERROR_REASON_CANONICAL_INVALID_CBOR,
        IdentityReason::from(invalid_claims()),
    )
    .into();
    assert_eq!(IdentityStackError::from(error), expected);
}
