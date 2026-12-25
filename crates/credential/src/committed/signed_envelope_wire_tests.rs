// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use super::{decode_legacy_transport, encode_legacy_transport, SignedCredentialTransport};

#[test]
fn signed_transport_keeps_the_historical_dag_cbor_bytes() {
    let payload = SignedCredentialTransport::default()
        .with_vc_canon(vec![0x01])
        .with_verification_key(vec![0x02])
        .with_sig(vec![0x03]);
    let golden = b"\xa3\x63sig\x41\x03\x68vc_canon\x41\x01\x70verification_key\x41\x02";
    assert_eq!(encode_legacy_transport(payload.clone()).unwrap(), golden);
    assert_eq!(decode_legacy_transport(golden).unwrap(), payload);
}

#[test]
fn reject_ambiguous_or_incomplete_transport_before_key_decoding() {
    // A fragmented spelling of the same key must not evade duplicate detection.
    let duplicate =
        b"\xa4\x63sig\x41a\x7f\x61s\x62ig\xff\x41b\x68vc_canon\x41c\x70verification_key\x41d";
    let missing = b"\xa2\x63sig\x41a\x68vc_canon\x41c";
    let empty = b"\xa3\x63sig\x40\x68vc_canon\x41c\x70verification_key\x41d";
    for bytes in [duplicate.as_slice(), missing.as_slice(), empty.as_slice()] {
        assert!(matches!(
            decode_legacy_transport(bytes),
            Err(super::VcError::InvalidCredential)
        ));
    }
}
