// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/contact/v1/contact.proto. DO NOT EDIT.

contact_projection! {
    pb::ContactMessage, MAX_CONTACT_MESSAGE_CBOR_BYTES,
    version: scalar,
    kind: scalar,
    session_id: octets,
    session_transcript_sha256: octets,
    message_id: scalar,
    content_type: optional,
    created_at: scalar,
    expires_at: scalar,
    payload: octets,
}

contact_projection! {
    pb::ContactFrame, MAX_CONTACT_FRAME_CBOR_BYTES,
    version: scalar,
    session_id: octets,
    message_id: scalar,
    seq: scalar,
    total: scalar,
    chunk: octets,
}
