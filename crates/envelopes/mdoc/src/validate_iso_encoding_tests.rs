// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISO edition encoding-boundary regression vectors.

#![allow(clippy::unwrap_used)]

use super::validate_tagged_encoding;
use crate::MdocValidationProfile::{Edition2Draft, Iso18013_5_2021};

fn wrapped(value: &[u8]) -> Vec<u8> {
    // Test vectors stay below the one-byte byte-string length boundary.
    let header = 0x40_u8
        .checked_add(u8::try_from(value.len()).unwrap())
        .unwrap();
    let mut bytes = vec![0xd8, 24, header];
    bytes.extend_from_slice(value);
    bytes
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[allow(clippy::unwrap_used)]
fn minimum_argument_rules_cover_every_2021_major_type() {
    for nonminimal in [
        [0x18, 0].as_slice(),
        [0x38, 0].as_slice(),
        [0x58, 0].as_slice(),
        [0x78, 0].as_slice(),
        [0x98, 0].as_slice(),
        [0xb8, 0].as_slice(),
        [0x81, 0x18, 0].as_slice(),
        [0xa1, 0, 0x18, 0].as_slice(),
    ] {
        for profile in [Iso18013_5_2021, Edition2Draft] {
            assert!(validate_tagged_encoding(&wrapped(nonminimal), profile).is_err());
        }
    }
    for minimal in [[0].as_slice(), &[0x20], &[0x40], &[0x60], &[0x80], &[0xa0]] {
        for profile in [Iso18013_5_2021, Edition2Draft] {
            assert_eq!(validate_tagged_encoding(&wrapped(minimal), profile), Ok(()));
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wider_tag_and_float_headers_are_distinct_from_length_headers() {
    for bytes in [
        [0xd9, 0, 24, 0x41, 0xa0].as_slice(),
        [0xd8, 24, 0x44, 0xd9, 0, 24, 0xf6].as_slice(),
        [0xd8, 24, 0x45, 0xfa, 0x3f, 0x80, 0, 0].as_slice(),
    ] {
        assert_eq!(validate_tagged_encoding(bytes, Iso18013_5_2021), Ok(()));
        assert!(validate_tagged_encoding(bytes, Edition2Draft).is_err());
    }
    for bytes in [
        [0xd8, 23, 0x41, 0xa0].as_slice(),
        [0xd8, 24, 0x58, 1, 0xa0].as_slice(),
        [0xd8, 24, 0x41].as_slice(),
        [0xd8, 24, 0x41, 0xa0, 0xf6].as_slice(),
        [0xd8, 24, 0x42, 0xa0, 0xf6].as_slice(),
        [0xd8, 24, 0x42, 0x9f, 0xff].as_slice(),
    ] {
        for profile in [Iso18013_5_2021, Edition2Draft] {
            assert!(validate_tagged_encoding(bytes, profile).is_err());
        }
    }
}
