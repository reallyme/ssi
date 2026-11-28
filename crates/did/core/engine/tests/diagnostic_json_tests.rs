// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility tests for the public DID validation diagnostic.

use reallyme_did_core::validate::{DidValidationCode, DidValidationIssue, DidValidationLocation};

#[test]
fn diagnostics_keep_the_original_json_bytes() -> Result<(), serde_json::Error> {
    let code = DidValidationCode::VerificationMethodInvalid;
    let location = DidValidationLocation::VerificationMethod;
    for (issue, expected) in [
        (
            DidValidationIssue::new(code, location),
            r#"{"code":"verification_method_invalid","location":"verification_method","index":null}"#,
        ),
        (
            DidValidationIssue::indexed(code, location, u32::MAX),
            r#"{"code":"verification_method_invalid","location":"verification_method","index":4294967295}"#,
        ),
    ] {
        assert_eq!(serde_json::to_string(&issue)?, expected);
        assert_eq!(serde_json::from_str::<DidValidationIssue>(expected)?, issue);
    }
    assert_eq!(
        serde_json::from_str::<DidValidationIssue>(
            r#"{"code":"verification_method_invalid","location":"verification_method"}"#,
        )?,
        DidValidationIssue::new(code, location)
    );
    assert_eq!(
        serde_json::from_str::<DidValidationIssue>(
            r#"{"code":{"verification_method_invalid":null},"location":{"verification_method":null}}"#,
        )?,
        DidValidationIssue::new(code, location)
    );
    Ok(())
}

#[test]
fn diagnostics_reject_invalid_labels_and_indices() {
    for input in [
        r#"{"code":"untrusted-identifier","location":"id"}"#,
        r#"{"code":"identifier_invalid","location":"untrusted-identifier"}"#,
        r#"{"code":"identifier_invalid"}"#,
        r#"{"code":"identifier_invalid","code":"context_invalid","location":"id"}"#,
        r#"{"code":"identifier_invalid","location":"id","index":4294967296}"#,
        r#"{"code":"identifier_invalid","location":"id","index":-1}"#,
        r#"{"code":"identifier_invalid","location":"id","index":"1"}"#,
    ] {
        assert!(matches!(
            serde_json::from_str::<DidValidationIssue>(input),
            Err(error) if !error.to_string().contains("untrusted-identifier")
        ));
    }
}

#[test]
fn malformed_index_errors_never_echo_untrusted_numbers() {
    let input = r#"{"code":"identifier_invalid","location":"id","index":12345678901234567890}"#;
    assert!(
        matches!(serde_json::from_str::<DidValidationIssue>(input), Err(error)
        if !error.to_string().contains("12345678901234567890"))
    );
}
