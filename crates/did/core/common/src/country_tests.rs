// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{is_iso_3166_alpha_2, ISO_3166_ALPHA_2};

#[test]
fn admits_assigned_iso_countries_and_territories() {
    for code in ["AD", "GB", "BQ", "SX", "ZW"] {
        assert!(is_iso_3166_alpha_2(code));
    }
    let (codes, remainder) = ISO_3166_ALPHA_2.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    assert_eq!(codes.len(), 249);
    assert!(codes.is_sorted_by(|left, right| left < right));
}

#[test]
fn rejects_reserved_unassigned_and_malformed_codes() {
    for code in ["UK", "EU", "ZZ", "XK", "AN", "gb", "G", "GB ", "G0", "Å"] {
        assert!(!is_iso_3166_alpha_2(code));
    }
}
