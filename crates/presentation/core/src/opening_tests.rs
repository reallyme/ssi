// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{decode_opening, encode_opening, ClaimOpeningView, MAX_ENCODED_BYTES};
use codec_base64url::bytes_to_base64url;

#[test]
fn canonical_opening_accepts_exact_path_and_depth_limits() -> Result<(), crate::VpError> {
    let view = ClaimOpeningView {
        claim_path: "AB",
        salt: &[1],
        value: &[2],
        index: 1,
        merkle_path: vec![[3u8].as_slice()].into(),
    };
    let encoded = "CgJBQhIBARoBAiABKgED";
    assert_eq!(encode_opening(&view)?, encoded);
    let decoded = decode_opening(encoded, 2, 1)?;
    assert_eq!(decoded.claim_path.as_ref(), "AB");
    assert_eq!(decoded.index, 1);
    assert_eq!(decoded.merkle_path.len(), 1);
    assert!(decoded
        .merkle_path
        .first()
        .is_some_and(|item| item.as_slice() == [3]));
    assert!(decode_opening(encoded, 1, 1).is_err());
    assert!(decode_opening(encoded, 2, 0).is_err());
    Ok(())
}

#[test]
fn empty_messages_and_malformed_base64url_are_rejected() {
    let empty = ClaimOpeningView {
        claim_path: "",
        salt: &[],
        value: &[],
        index: 0,
        merkle_path: Vec::new().into(),
    };
    assert!(encode_opening(&empty).is_err());
    for input in ["IAE=", "IAF", "IAE ", "IA+", "IA/"] {
        assert!(decode_opening(input, 2, 1).is_err());
    }
}

#[test]
fn rejects_noncanonical_unknown_truncated_and_oversized_openings() {
    for bytes in [
        [0x0a, 1, 65, 0x20, 1, 0x20, 2].as_slice(),
        &[0x0a, 1, 65, 0x20, 0x81, 0],
        &[0x0a, 1, 65, 0x20, 0],
        &[0x0a, 1, 65, 0x30, 1],
        &[0x0a, 2, 1],
        &[0x0a, 2, 65, 66],
        &[0x0a, 1, 65, 0x2a, 1, 1],
        &[0x20, 1, 0x0a, 1, 65],
        br#"["a","b","c",1,[]]"#,
        b"[]",
    ] {
        assert!(decode_opening(&bytes_to_base64url(bytes), 1, 0).is_err());
    }
    assert!(decode_opening("", 1, 0).is_err());
    assert!(decode_opening(&"A".repeat(MAX_ENCODED_BYTES + 1), 1, 0).is_err());
}
