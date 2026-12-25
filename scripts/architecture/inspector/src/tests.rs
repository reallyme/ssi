// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{decode_inventory, inspect_files, ErrorReason, InspectorError};

const FIXTURE_LIMIT: usize = 4096;

#[test]
fn empty_repository_requires_explicit_counts() -> Result<(), InspectorError> {
    let empty = decode_inventory(br#"{"rustCount":0,"manifestCount":0}"#, FIXTURE_LIMIT)?;
    let facts = inspect_files(empty)?;
    assert!(facts.rust.is_empty() && facts.manifests.is_empty());
    Ok(())
}

#[test]
fn missing_ambiguous_or_inconsistent_counts_fail_closed() {
    for input in [
        r#"{}"#,
        r#"{"rustCount":0}"#,
        r#"{"manifestCount":0}"#,
        r#"{"rustCount":1,"manifestCount":0}"#,
        r#"{"rustCount":0,"manifestCount":1}"#,
        r#"{"rustCount":0,"rust_count":0,"manifestCount":0}"#,
        r#"{"rust":[{"path":"lib.rs","source":""}],"rustCount":0,"manifestCount":0}"#,
    ] {
        assert!(matches!(
            decode_inventory(input.as_bytes(), FIXTURE_LIMIT),
            Err(InspectorError {
                reason: ErrorReason::InvalidInput
            })
        ));
    }
}
