// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "generated")]

//! Compatibility and ownership checks for the generated commitment projection.

use buffa::{DecodeError, DecodeOptions, Message};
use reallyme_ssi_proto::generated::legacy_commitment::LegacyCommitmentValue;
use zeroize::Zeroize;

#[test]
fn generated_projection_retains_explicit_null_and_exact_numeric_lexemes(
) -> Result<(), serde_json::Error> {
    for (kind, payload, json) in [
        ("null", "null", r#"{"t":"null","v":null}"#),
        (
            "unsigned",
            "18446744073709551615",
            r#"{"t":"unsigned","v":18446744073709551615}"#,
        ),
    ] {
        let value = LegacyCommitmentValue::default()
            .with_t(kind)
            .with_v(payload.as_bytes().to_vec());
        assert_eq!(serde_json::to_string(&value)?, json);
    }
    Ok(())
}

#[test]
fn generated_projection_rejects_invalid_or_oversized_payloads() -> Result<(), buffa::EncodeError> {
    let invalid = LegacyCommitmentValue::default()
        .with_t("null")
        .with_v(b"}".to_vec());
    assert!(serde_json::to_vec(&invalid).is_err());
    let wire = invalid.try_encode_to_vec()?;
    let decode = DecodeOptions::new().reject_unknown_fields();
    assert!(matches!(
        decode.decode_from_slice::<LegacyCommitmentValue>(&wire),
        Err(DecodeError::Custom("invalid commitment value JSON"))
    ));
    let raw = format!(
        "\"{}\"",
        "x".repeat(reallyme_ssi_proto::CommitmentJsonValue::MAX_BYTES)
    );
    let message = LegacyCommitmentValue::default()
        .with_t("string")
        .with_v(raw.into_bytes());
    assert!(serde_json::to_vec(&message).is_err());
    let wire = message.try_encode_to_vec()?;
    assert!(matches!(
        decode.decode_from_slice::<LegacyCommitmentValue>(&wire),
        Err(DecodeError::MessageTooLarge)
    ));
    Ok(())
}

#[test]
fn generated_projection_redacts_and_clears_its_value() {
    let mut value = LegacyCommitmentValue::default()
        .with_t("string")
        .with_v(br#""private claim""#.to_vec());
    let debug = format!("{value:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("private claim"));
    value.zeroize();
    assert!(value.v.is_empty());
}
