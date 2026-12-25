// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64::bytes_to_base64;
use zeroize::Zeroizing;

use super::{
    inspect_canonical_base64, valid_jpeg_data_url, JPEG_END, JPEG_START, MAX_PORTRAIT_BYTES,
    PORTRAIT_BASE64_CHUNK_BYTES, SD_JWT_JPEG_DATA_URL_PREFIX,
};

#[test]
fn shared_decoder_preserves_the_maximum_portrait_size() {
    let mut portrait = Zeroizing::new(vec![0x42; MAX_PORTRAIT_BYTES]);
    for (slot, marker) in portrait.iter_mut().zip(JPEG_START) {
        *slot = marker;
    }
    for (slot, marker) in portrait.iter_mut().rev().zip(JPEG_END.into_iter().rev()) {
        *slot = marker;
    }
    assert!(portrait.starts_with(&JPEG_START) && portrait.ends_with(&JPEG_END));
    let encoded = Zeroizing::new(bytes_to_base64(&portrait));
    let url = Zeroizing::new(format!("{SD_JWT_JPEG_DATA_URL_PREFIX}{}", encoded.as_str()));
    assert!(valid_jpeg_data_url(&url));
    portrait.push(0);
    let encoded = Zeroizing::new(bytes_to_base64(&portrait));
    assert!(inspect_canonical_base64(&encoded).is_none());
}

#[test]
fn padding_is_allowed_only_at_the_end_of_the_complete_input() {
    let mut encoded = "A".repeat(PORTRAIT_BASE64_CHUNK_BYTES - 4);
    encoded.push_str("AA==AAAA");
    assert!(inspect_canonical_base64(&encoded).is_none());
}

#[test]
fn malformed_portrait_encodings_fail_closed() {
    for encoded in [
        "",
        "/9j/2Q",
        "/9j/2R==",
        "/9j_2Q==",
        "éééé",
        "AAAA====",
        "AA==AAAA",
        " /9j/2Q==",
    ] {
        assert!(inspect_canonical_base64(encoded).is_none());
    }
    assert!(!valid_jpeg_data_url("data:image/jpeg;base64,AAAA"));
    assert!(valid_jpeg_data_url("data:image/jpeg;base64,/9j/2Q=="));
}
