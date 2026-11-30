// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private error projections preserve canonical wire bytes and guarded ownership.
#![cfg(feature = "generated")]

use buffa::{bytes::Buf, DecodeError, DecodeOptions, Message};
use reallyme_ssi_proto::generated::{
    guarded_common as guarded, proto::reallyme::identity::common::v1 as public,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

const WIRE: &[u8] = b"\x08\x07\x10\x17\x1a\x07corr_01";

#[test]
fn canonical_error_bytes_decode_into_independent_wipe_owners() -> Result<(), DecodeError> {
    fn wipe_owner<T: Zeroize + ZeroizeOnDrop>() {}
    wipe_owner::<guarded::IdentityStackError>();
    let options = DecodeOptions::new().reject_unknown_fields();
    let public = options.decode_from_slice::<public::IdentityStackError>(WIRE)?;
    for boundary in 0..=WIRE.len() {
        let (left, right) = WIRE
            .split_at_checked(boundary)
            .ok_or(DecodeError::UnexpectedEof)?;
        let mut fragments = left.chain(right);
        let mut private = options.decode::<guarded::IdentityStackError>(&mut fragments)?;
        assert_eq!(private.encode_to_vec(), WIRE);
        assert_eq!(private.domain.to_i32(), public.domain.to_i32());
        assert_eq!(private.reason_code, public.reason_code);
        assert_eq!(&*private.correlation_id, public.correlation_id.as_str());
        assert!(!format!("{private:?}").contains("corr_01"));
        let independent = private.clone();
        private.zeroize();
        assert!(private.correlation_id.is_empty());
        assert_eq!(private.reason_code, 0);
        assert_eq!(independent.encode_to_vec(), WIRE);
    }
    Ok(())
}

#[test]
fn late_unknown_and_invalid_utf8_fail_under_explicit_admission_limits() -> Result<(), DecodeError> {
    for (wire, expected) in [
        (b"\x08\x07\x1a\x01\xff".as_slice(), DecodeError::InvalidUtf8),
        (
            b"\x08\x07\x1a\x07corr_01\x20\x01".as_slice(),
            DecodeError::UnknownFieldLimitExceeded,
        ),
    ] {
        for boundary in 0..=wire.len() {
            let (left, right) = wire
                .split_at_checked(boundary)
                .ok_or(DecodeError::UnexpectedEof)?;
            let mut fragments = left.chain(right);
            let error = DecodeOptions::new()
                .with_max_message_size(32)
                .with_recursion_limit(4)
                .reject_unknown_fields()
                .decode::<guarded::IdentityStackError>(&mut fragments);
            assert_eq!(error.err(), Some(expected.clone()));
        }
    }
    Ok(())
}

#[test]
fn owned_json_is_compatible_and_unknown_fields_are_redacted() -> Result<(), serde_json::Error> {
    let json = r#"{"domain":"IDENTITY_STACK_ERROR_DOMAIN_WALLET","reasonCode":23,"correlationId":"corr_01"}"#;
    let private: guarded::IdentityStackError = serde_json::from_str(json)?;
    assert_eq!(private.encode_to_vec(), WIRE);
    let ordinary: public::IdentityStackError =
        serde_json::from_str(&serde_json::to_string(&private)?)?;
    assert_eq!(ordinary.encode_to_vec(), WIRE);
    let invalid = r#"{"correlationId":"corr_01","private_unknown_marker":true}"#;
    let result = serde_json::from_str::<guarded::IdentityStackError>(invalid);
    assert!(result.is_err());
    if let Err(error) = result {
        assert!(!error.to_string().contains("private_unknown_marker"));
        assert!(!error.to_string().contains("corr_01"));
    }
    Ok(())
}

#[test]
fn guarded_error_has_no_ordinary_view_surface_or_unknown_storage() {
    let generated =
        include_str!("../src/generated/guarded_common/reallyme.identity.common.v1.errors.rs");
    assert!(!generated.contains("HasMessageView"));
    assert!(!generated.contains("OwnedView"));
    assert!(!generated.contains("__buffa_unknown_fields"));
}
