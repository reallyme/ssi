// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]
//! Public contact delivery API over the core framing and validator crates.
//!
//! This crate provides a typed boundary for SDK and wallet layers.
//! It composes deterministic message construction, frame fragmentation, and
//! validation without owning any platform NFC/BLE I/O.

#[path = "error.rs"]
mod error;

pub use error::ContactApiError;

use identity_presentation_delivery_contact_core::{
    derive_contact_message_id, derive_contact_session_id, encode_contact_message_cbor,
    fragment_message, sha256_bytes, ContactLimits, ContactMessage, ContactPayloadKind,
    MAX_CONTACT_MESSAGE_LIFETIME_SECONDS,
};
use identity_presentation_delivery_contact_validator::{
    validate_contact_frames_cbor, validate_contact_message_cbor, ValidatedContactEnvelope,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/contact_result_api.rs");

impl core::fmt::Debug for BuildContactMessageInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("BuildContactMessageInput")
            .field("contents", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for BuiltContactMessage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("BuiltContactMessage")
            .field("contents", &"<redacted>")
            .finish()
    }
}

include!("generated/contact_operations_api.rs");

fn build_contact_message_cbor_impl(
    mut input: BuildContactMessageInput,
    limits: &ContactLimits,
) -> Result<BuiltContactMessage, ContactApiError> {
    if input.payload.len() > limits.max_message_bytes {
        return Err(ContactApiError::InvalidInput);
    }
    if input.ttl_secs == 0 || input.ttl_secs > MAX_CONTACT_MESSAGE_LIFETIME_SECONDS {
        return Err(ContactApiError::InvalidInput);
    }
    limits
        .validate()
        .map_err(|error| ContactApiError::from_component(error, ContactApiError::InvalidInput))?;

    let transcript_hash = sha256_bytes(&input.session_transcript_cbor);
    let session_id = derive_contact_session_id(&input.session_transcript_cbor).to_vec();
    let message_id =
        derive_contact_message_id(&input.session_transcript_cbor, &input.payload, input.kind)?;

    let msg = ContactMessage {
        version: "1.0".into(),
        kind: input.kind,
        session_id: session_id.clone(),
        session_transcript_sha256: transcript_hash.to_vec(),
        message_id,
        content_type: core::mem::take(&mut input.content_type),
        created_at: input.now_unix,
        expires_at: input
            .now_unix
            .checked_add(input.ttl_secs)
            .ok_or(ContactApiError::InvalidInput)?,
        payload: core::mem::take(&mut input.payload),
    };

    let message_cbor = encode_contact_message_cbor(&msg)?;
    if message_cbor.len() > limits.max_message_bytes {
        return Err(ContactApiError::InvalidInput);
    }

    Ok(BuiltContactMessage {
        session_id,
        message_id,
        message_cbor,
    })
}

fn build_contact_frames_cbor_impl(
    session_id: &[u8],
    message_id: u32,
    message_cbor: &[u8],
    limits: &ContactLimits,
) -> Result<Vec<Vec<u8>>, ContactApiError> {
    Ok(fragment_message(
        session_id,
        message_id,
        message_cbor,
        limits,
    )?)
}

fn validate_contact_message_impl(
    message_cbor: &[u8],
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
    limits: &ContactLimits,
) -> Result<ValidatedContactEnvelope, ContactApiError> {
    Ok(validate_contact_message_cbor(
        message_cbor,
        expected_session_transcript_cbor,
        now_unix,
        limits,
    )?)
}

fn validate_contact_frames_impl(
    frames_cbor: &[Vec<u8>],
    expected_session_transcript_cbor: &[u8],
    now_unix: u64,
    limits: &ContactLimits,
) -> Result<ValidatedContactEnvelope, ContactApiError> {
    Ok(validate_contact_frames_cbor(
        frames_cbor,
        expected_session_transcript_cbor,
        now_unix,
        limits,
    )?)
}
