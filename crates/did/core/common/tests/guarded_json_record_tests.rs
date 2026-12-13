// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Record parity and fail-closed behavior of the exact-size JSON writer.

#![allow(clippy::unwrap_used)]

use core::cell::Cell;

use reallyme_ssi_core::encode_json::encode_guarded_json;
use reallyme_ssi_core::validate_json::JsonBoundaryErrorReason;
use reallyme_ssi_proto::generated::legacy_credential::JwkThumbprintProjection;
use serde::{Serialize, Serializer};

#[test]
fn generated_thumbprint_record_retains_its_exact_json() {
    for y in [None, Some("y".repeat(256))] {
        let mut record = JwkThumbprintProjection::default()
            .with_crv("P-256".to_owned())
            .with_kty("EC".to_owned())
            .with_x("x".repeat(256));
        record.y = y.map(Into::into);
        assert_eq!(
            encode_guarded_json(&record).unwrap().as_slice(),
            serde_json::to_vec(&record).unwrap()
        );
    }
}

// Deliberately violate the writer's deterministic-serialization precondition.
// Both an undersized and an oversized second pass must reject the output.
struct ChangingSize<'a> {
    calls: Cell<usize>,
    first: &'a str,
    second: &'a str,
}

impl Serialize for ChangingSize<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let call = self.calls.get();
        self.calls.set(call.saturating_add(1));
        serializer.serialize_str(if call == 0 { self.first } else { self.second })
    }
}

#[test]
fn inconsistent_serialized_lengths_fail_with_the_fixed_typed_error() {
    for (first, second) in [
        ("short", "longer private text"),
        ("longer private text", "short"),
    ] {
        let input = ChangingSize {
            calls: Cell::new(0),
            first,
            second,
        };
        let error = encode_guarded_json(&input).unwrap_err();
        assert_eq!(error.reason, JsonBoundaryErrorReason::InvalidDocument);
    }
}
