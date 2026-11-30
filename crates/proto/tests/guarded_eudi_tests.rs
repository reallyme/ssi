// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Guarded embeddings retain the public EUDI wire and JSON contracts.
#![cfg(feature = "generated")]

use buffa::{bytes::Buf, DecodeError, DecodeOptions, Message, MessageView};
use reallyme_ssi_proto::generated::{guarded_eudi as guarded, proto::identity::eudi::v1 as public};
use zeroize::{Zeroize, ZeroizeOnDrop};

const REFERENCE: &[u8] = b"\x08\x01\x12\x07REQ_001";
const CONTROL: &[u8] = b"\x0a\x0b\x08\x01\x12\x07REQ_001\x3a\x07applies";
const UNICODE: &[u8] = b"\x12\x08R\xe2\x82\xac\xf0\x90\x8d\x88";
const MAXIMUM_FIXTURE_BYTES: usize = 1024;

fn require_cleanup<T: Zeroize + ZeroizeOnDrop>() {}

fn assert_wire_pair<P: Message, G: Message + Zeroize + ZeroizeOnDrop>(
    wire: &[u8],
) -> Result<(), DecodeError> {
    let options = DecodeOptions::new()
        .reject_unknown_fields()
        .with_max_message_size(MAXIMUM_FIXTURE_BYTES)
        .with_recursion_limit(8);
    let ordinary = options.decode_from_slice::<P>(wire)?;
    let mut guarded = options.decode_from_slice::<G>(wire)?;
    assert_eq!(ordinary.encode_to_vec(), wire);
    assert_eq!(guarded.encode_to_vec(), wire);
    guarded.zeroize();
    assert!(guarded.encode_to_vec().is_empty());
    Ok(())
}

#[test]
fn every_embedding_has_owned_and_borrowed_cleanup() {
    require_cleanup::<guarded::EudiCatalogueValidation>();
    require_cleanup::<guarded::EudiPidValidation>();
    require_cleanup::<guarded::EudiRequirementReference>();
    require_cleanup::<guarded::EudiRequirementControl>();
    require_cleanup::<guarded::EudiRequirementRegistrySummary>();
    require_cleanup::<guarded::EudiRequirementEvidence>();
    require_cleanup::<guarded::EudiCatalogueValidationView<'_>>();
    require_cleanup::<guarded::EudiPidValidationView<'_>>();
    require_cleanup::<guarded::EudiRequirementReferenceView<'_>>();
    require_cleanup::<guarded::EudiRequirementControlView<'_>>();
    require_cleanup::<guarded::EudiRequirementRegistrySummaryView<'_>>();
}

#[test]
fn frozen_public_wire_bytes_are_identical_in_the_guarded_projection() -> Result<(), DecodeError> {
    assert_wire_pair::<public::EudiCatalogueValidation, guarded::EudiCatalogueValidation>(
        b"\x08\x01\x10\x02\x40\x01",
    )?;
    assert_wire_pair::<public::EudiPidValidation, guarded::EudiPidValidation>(b"\x08\x01")?;
    assert_wire_pair::<public::EudiRequirementReference, guarded::EudiRequirementReference>(
        REFERENCE,
    )?;
    assert_wire_pair::<public::EudiRequirementControl, guarded::EudiRequirementControl>(CONTROL)?;
    assert_wire_pair::<
        public::EudiRequirementRegistrySummary,
        guarded::EudiRequirementRegistrySummary,
    >(b"\x08\x01\x20\x01")
}

#[test]
fn fragmented_unicode_and_late_utf8_errors_keep_the_guarded_field_policy() -> Result<(), DecodeError>
{
    let mut invalid = UNICODE.to_vec();
    *invalid.last_mut().ok_or(DecodeError::UnexpectedEof)? = 0xff;
    for wire in [UNICODE, invalid.as_slice()] {
        for boundary in 0..=wire.len() {
            let (left, right) = wire
                .split_at_checked(boundary)
                .ok_or(DecodeError::UnexpectedEof)?;
            let mut fragments = left.chain(right);
            let result = DecodeOptions::new()
                .with_max_message_size(MAXIMUM_FIXTURE_BYTES)
                .reject_unknown_fields()
                .decode::<guarded::EudiRequirementReference>(&mut fragments);
            if wire == UNICODE {
                let value = result?;
                assert_eq!(value.encode_to_vec(), UNICODE);
                assert_eq!(fragments.remaining(), 0);
            } else {
                assert_eq!(result.err(), Some(DecodeError::InvalidUtf8));
            }
        }
    }
    Ok(())
}

#[test]
fn cloned_owners_are_independent_and_views_cannot_export_json() -> Result<(), DecodeError> {
    let mut value = guarded::EudiRequirementReference::decode_from_slice(REFERENCE)?;
    let independent = value.clone();
    assert_ne!(value.identifier.as_ptr(), independent.identifier.as_ptr());
    Message::clear(&mut value);
    assert!(value.identifier.is_empty());
    assert_eq!(independent.encode_to_vec(), REFERENCE);
    assert!(!format!("{independent:?}").contains("REQ_001"));
    let view = guarded::EudiRequirementReferenceView::decode_view(REFERENCE)?;
    assert_eq!(view.to_owned_message()?.encode_to_vec(), REFERENCE);
    assert!(serde_json::to_string(&view).is_err());
    let empty = guarded::EudiRequirementControlView::decode_view(&[])?;
    assert!(serde_json::to_string(&empty).is_err());
    Ok(())
}

#[test]
fn strict_admission_rejects_nested_unknowns_and_size_excess() {
    // The unknown tag is inside the imported requirement reference, not at its parent.
    let nested = [0x0a, 0x03, 0xf8, 0x07, 0x01];
    let options = DecodeOptions::new().reject_unknown_fields();
    assert_eq!(
        options
            .decode_from_slice::<guarded::EudiRequirementControl>(&nested)
            .err(),
        Some(DecodeError::UnknownFieldLimitExceeded)
    );
    assert_eq!(
        options
            .decode_view::<guarded::EudiRequirementControlView<'_>>(&nested)
            .err(),
        Some(DecodeError::UnknownFieldLimitExceeded)
    );
    assert!(DecodeOptions::new()
        .with_max_message_size(1)
        .decode_from_slice::<guarded::EudiRequirementReference>(REFERENCE)
        .is_err());
}

#[test]
fn public_unknown_roundtrips_remain_available() -> Result<(), DecodeError> {
    let wire = [0x08, 0x01, 0xf8, 0x07, 0x01];
    let ordinary = public::EudiCatalogueValidation::decode_from_slice(&wire)?;
    assert_eq!(ordinary.encode_to_vec(), wire);
    assert_eq!(
        DecodeOptions::new()
            .reject_unknown_fields()
            .decode_from_slice::<guarded::EudiCatalogueValidation>(&wire)
            .err(),
        Some(DecodeError::UnknownFieldLimitExceeded)
    );
    Ok(())
}

#[test]
fn owned_json_stays_compatible_and_late_unknown_keys_do_not_leak() -> Result<(), serde_json::Error>
{
    let ordinary: public::EudiRequirementControl = serde_json::from_str(
        r#"{"reference":{"source":1,"identifier":"REQ_001"},"applicability":"applies"}"#,
    )?;
    let guarded: guarded::EudiRequirementControl =
        serde_json::from_str(&serde_json::to_string(&ordinary)?)?;
    assert_eq!(guarded.encode_to_vec(), CONTROL);
    let ordinary_again: public::EudiRequirementControl =
        serde_json::from_str(&serde_json::to_string(&guarded)?)?;
    assert_eq!(ordinary_again.encode_to_vec(), CONTROL);
    let invalid = r#"{"identifier":"REQ_001","private_unknown_marker":true}"#;
    let result = serde_json::from_str::<guarded::EudiRequirementReference>(invalid);
    assert!(result.is_err());
    if let Err(error) = result {
        assert!(!error.to_string().contains("private_unknown_marker"));
        assert!(!error.to_string().contains("REQ_001"));
    }
    Ok(())
}
