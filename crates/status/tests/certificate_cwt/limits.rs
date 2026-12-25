// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use flate2::{write::ZlibEncoder, Compression};
use reallyme_cose::CoseSignatureAlgorithm;
use reallyme_credential_status::{
    verify_token_status_list_cwt_with_x5chain, TokenStatusListError,
    TokenStatusListFreshnessPolicy, TokenStatusListInvalidReason, MAX_COMPRESSED_STATUS_BYTES,
    MAX_IDENTIFIER_LIST_ENTRIES, MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES,
    MAX_IDENTIFIER_LIST_METADATA_ENTRIES, MAX_TOKEN_STATUS_CWT_BYTES,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::io::Write;
use zeroize::Zeroizing;

use super::support::{
    bytes, claim, claims, identifiers, integer, metadata, status, text, Fixture, IDENTIFIER_TYPE,
    NOW, STATUS_TYPE, URI,
};

fn invalid() -> TokenStatusListError {
    TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidCwtClaims)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_cwt_budget_authenticates_a_valid_list_above_the_historical_default() {
    let fixture = Fixture::new();
    let mut packed = Zeroizing::new(Vec::new());
    // A deterministic hash corpus resists compression so this exercises the
    // encoded-envelope budget, rather than only a large decompressed list.
    for counter in 0_u32..4096 {
        let block = reallyme_crypto::sha2::digest(&counter.to_be_bytes());
        packed.extend_from_slice(block.as_bytes());
    }
    let mut compressed = Zeroizing::new(Vec::new());
    let mut compressor = ZlibEncoder::new(&mut *compressed, Compression::default());
    compressor.write_all(&packed).unwrap();
    compressor.finish().unwrap();
    let payload = claims(
        65_533,
        Value::Map(vec![
            (text("bits"), integer(1)),
            (text("lst"), Value::Bytes(compressed.to_vec())),
        ]),
    );
    let token = fixture.sign(&payload, STATUS_TYPE);
    assert!(token.len() > reallyme_cose::limits::MAX_COSE_SIGN1_BYTES);
    assert!(token.len() < MAX_TOKEN_STATUS_CWT_BYTES);
    let receipt = fixture.status(&token).unwrap();
    assert_eq!(receipt.packed_statuses(), packed.as_slice());

    for budget in [
        reallyme_cose::limits::MAX_COSE_SIGN1_BYTES,
        token.len().checked_sub(1).unwrap(),
    ] {
        let policy = reallyme_cose::CosePolicy::new()
            .with_require_tagged_sign1(true)
            .allow_cose_algorithm(CoseSignatureAlgorithm::Es256)
            .unwrap()
            .with_max_cose_sign1_bytes(budget);
        let calls = std::cell::Cell::new(0_usize);
        let failure = reallyme_cose::cose_verify1_with_x5chain_and_exact_algorithm(
            &token,
            &policy,
            |_, _| {
                calls.set(calls.get().checked_add(1).unwrap());
                Some(fixture.public.to_vec())
            },
        )
        .err()
        .unwrap();
        assert_eq!(
            failure.reason(),
            reallyme_cose::CoseError::ResourceLimitExceeded.reason()
        );
        assert_eq!(calls.get(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_cwt_bounds_transport_compressed_bytes_and_nested_work() {
    let fixture = Fixture::new();
    let calls = std::cell::Cell::new(0);
    assert!(
        ((verify_token_status_list_cwt_with_x5chain(
            &vec![0; MAX_TOKEN_STATUS_CWT_BYTES + 1],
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
            == Some(IdentityReason::from(TokenStatusListError::Authentication)))
    );
    assert_eq!(calls.get(), 0);
    let oversized = Value::Map(vec![
        (text("bits"), integer(1)),
        (
            text("lst"),
            Value::Bytes(vec![0; MAX_COMPRESSED_STATUS_BYTES + 1]),
        ),
    ]);
    let token = fixture.sign(&claims(65_533, oversized), STATUS_TYPE);
    assert_eq!(
        IdentityReason::from(fixture.status(&token).unwrap_err()),
        IdentityReason::from(invalid())
    );
    let mut nested = Value::Null;
    for _ in 0..40 {
        nested = Value::Array(vec![nested]);
    }
    let mut payload = claims(65_533, status(1));
    payload.as_map_mut().unwrap().push(claim(10, nested));
    assert_eq!(
        IdentityReason::from(
            fixture
                .status(&fixture.sign(&payload, STATUS_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_identifier_accepts_maximum_identifier_and_metadata_sizes() {
    let fixture = Fixture::new();
    let identifier = vec![7; MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES];
    let map = Value::Map(
        (0..MAX_IDENTIFIER_LIST_METADATA_ENTRIES)
            .map(|index| (integer(u64::try_from(index).unwrap()), Value::Null))
            .collect(),
    );
    let token = fixture.sign(
        &claims(
            65_530,
            identifiers(vec![(Value::Bytes(identifier.clone()), map)]),
        ),
        IDENTIFIER_TYPE,
    );
    assert_eq!(
        fixture.identifiers(&token).unwrap().status(&identifier),
        Ok(reallyme_credential_status::RevocationStatus::Revoked)
    );
    let too_many = (0..=MAX_IDENTIFIER_LIST_ENTRIES)
        .map(|index| {
            (
                Value::Bytes(u64::try_from(index).unwrap().to_be_bytes().to_vec()),
                Value::Map(Vec::new()),
            )
        })
        .collect();
    let token = fixture.sign(&claims(65_530, identifiers(too_many)), IDENTIFIER_TYPE);
    assert_eq!(
        IdentityReason::from(fixture.identifiers(&token).unwrap_err()),
        IdentityReason::from(invalid())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_lists_reject_duplicate_nested_members_and_invalid_utf8() {
    let fixture = Fixture::new();
    let list = Value::Map(vec![
        (text("bits"), integer(1)),
        (text("bits"), integer(1)),
        (text("lst"), Value::Bytes(Vec::new())),
    ]);
    assert_eq!(
        IdentityReason::from(
            fixture
                .status(&fixture.sign(&claims(65_533, list), STATUS_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid())
    );
    let duplicate_metadata = Value::Map(vec![
        (text("reason"), integer(1)),
        (text("reason"), integer(2)),
    ]);
    let token = fixture.sign(
        &claims(
            65_530,
            identifiers(vec![(Value::Bytes(vec![1]), duplicate_metadata)]),
        ),
        IDENTIFIER_TYPE,
    );
    assert_eq!(
        IdentityReason::from(fixture.identifiers(&token).unwrap_err()),
        IdentityReason::from(invalid())
    );
    let mut malformed = bytes(&claims(
        65_530,
        identifiers(vec![(Value::Bytes(vec![1]), metadata())]),
    ));
    let offset = malformed
        .windows(URI.len())
        .position(|window| window == URI.as_bytes())
        .unwrap();
    malformed[offset] = 0xff;
    let token = fixture.sign_bytes(&malformed, fixture.options(IDENTIFIER_TYPE));
    assert_eq!(
        IdentityReason::from(fixture.identifiers(&token).unwrap_err()),
        IdentityReason::from(invalid())
    );
    let mut payload = claims(65_530, identifiers(Vec::new()));
    payload
        .as_map_mut()
        .unwrap()
        .push(claim(65_530, identifiers(Vec::new())));
    assert_eq!(
        IdentityReason::from(
            fixture
                .identifiers(&fixture.sign(&payload, IDENTIFIER_TYPE))
                .unwrap_err()
        ),
        IdentityReason::from(invalid())
    );
}
