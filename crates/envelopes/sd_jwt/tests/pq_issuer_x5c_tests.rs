// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]
//! Protected header admission for PQ certificate chains.

use reallyme_codec::{base64::bytes_to_base64, base64url::bytes_to_base64url};
use reallyme_sd_jwt::{parse_sd_jwt_issuer_x5c, SdJwtEnvelopeError};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use serde_json::json;

#[test]
fn parses_pq_sized_chain_within_the_protected_header_budget() {
    let leaf = vec![0x5a; 8 * 1024];
    let signer = vec![0xa5; 8 * 1024];
    let compact = |chain| {
        let header = json!({"alg": "ML-DSA-87", "x5c": chain});
        format!(
            "{}.e30.AA~",
            bytes_to_base64url(header.to_string().as_bytes())
        )
    };
    assert_eq!(
        parse_sd_jwt_issuer_x5c(&compact(vec![
            bytes_to_base64(&leaf),
            bytes_to_base64(&signer)
        ]))
        .expect("bounded x5c framing"),
        vec![leaf, signer]
    );
    let over_budget = vec![0x5a; 28 * 1024];
    let rejected = parse_sd_jwt_issuer_x5c(&compact(vec![bytes_to_base64(&over_budget)]))
        .expect_err("oversized protected header");
    assert!(
        IdentityCoreErrorReason::from(rejected)
            == IdentityCoreErrorReason::from(SdJwtEnvelopeError::InvalidIssuerJwt)
    );
}
