// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic contact identifiers shared by builders and validators.
//!
//! Builders and validators must derive identifiers from the same transcript,
//! payload, and kind bytes; keeping the derivation here prevents the two sides
//! from drifting apart.

use crate::{sha256_bytes, sha256_concat, ContactDeliveryError, ContactPayloadKind};
use crate::{CONTACT_MESSAGE_ID_BYTES, CONTACT_SESSION_ID_BYTES};

include!("generated/derive_operations_api.rs");

fn contact_payload_kind_label_impl(kind: ContactPayloadKind) -> &'static str {
    match kind {
        ContactPayloadKind::Engagement => reallyme_ssi_proto::generated::proto::identity::contact::v1::ContactMessageKind::CONTACT_MESSAGE_KIND_ENGAGEMENT_JSON_NAME,
        ContactPayloadKind::Request => reallyme_ssi_proto::generated::proto::identity::contact::v1::ContactMessageKind::CONTACT_MESSAGE_KIND_REQUEST_JSON_NAME,
        ContactPayloadKind::Response => reallyme_ssi_proto::generated::proto::identity::contact::v1::ContactMessageKind::CONTACT_MESSAGE_KIND_RESPONSE_JSON_NAME,
    }
}

include!("generated/derive_providers_api.rs");

#[must_use]
fn derive_contact_session_id_impl(
    session_transcript_cbor: &[u8],
) -> [u8; CONTACT_SESSION_ID_BYTES] {
    let transcript_hash = sha256_bytes(session_transcript_cbor);
    // Contact session IDs use the first 128 bits of SHA-256. The return
    // type makes a change to the schema width a compile-time mismatch.
    const SHA256_PREFIX_BYTES: usize = 16;
    let mut session_id = [0_u8; SHA256_PREFIX_BYTES];
    for (slot, octet) in session_id.iter_mut().zip(transcript_hash) {
        *slot = octet;
    }
    session_id
}

fn derive_contact_message_id_impl(
    session_transcript_cbor: &[u8],
    payload: &[u8],
    kind: ContactPayloadKind,
) -> Result<u32, ContactDeliveryError> {
    let digest = sha256_concat(
        session_transcript_cbor,
        payload,
        contact_payload_kind_label(kind).as_bytes(),
    )?;
    let [a, b, c, d, ..] = digest;
    let id_bytes: [u8; CONTACT_MESSAGE_ID_BYTES] = [a, b, c, d];
    Ok(u32::from_le_bytes(id_bytes))
}
