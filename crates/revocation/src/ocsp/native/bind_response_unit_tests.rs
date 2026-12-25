// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_response_nonce;
use crate::ocsp::OcspError;

#[test]
fn nonce_comparison_rejects_absent_or_different_values() {
    assert_eq!(validate_response_nonce(Some(&[1]), Some(&[1])), Ok(()));
    assert_eq!(
        validate_response_nonce(Some(&[1]), Some(&[2])),
        Err(OcspError::InvalidResponse)
    );
    assert_eq!(
        validate_response_nonce(None, Some(&[1])),
        Err(OcspError::InvalidResponse)
    );
}

#[test]
fn shared_nonce_comparison_preserves_length_and_presence_policy() {
    assert_eq!(validate_response_nonce(None, None), Ok(()));
    assert_eq!(validate_response_nonce(Some(&[1]), None), Ok(()));
    assert_eq!(
        validate_response_nonce(Some(&[1; 32]), Some(&[1; 32])),
        Ok(())
    );
    for (response, expected) in [
        (Some([].as_slice()), None),
        (None, Some([].as_slice())),
        (Some([1; 33].as_slice()), None),
        (Some([1].as_slice()), Some([1; 2].as_slice())),
        (Some([1; 32].as_slice()), Some([1; 33].as_slice())),
    ] {
        assert_eq!(
            validate_response_nonce(response, expected),
            Err(OcspError::InvalidResponse)
        );
    }
}
