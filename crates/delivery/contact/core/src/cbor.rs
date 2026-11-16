// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Write};

use ciborium::de::from_reader_with_buffer;
use ciborium::ser::into_writer;
use reallyme_ssi_proto::generated::proto::identity::contact::v1 as pb;
use reallyme_ssi_proto::GuardedBytes;
use serde::de::DeserializeOwned;
use serde::Serialize;
use zeroize::Zeroizing;

#[path = "cbor/projection.rs"]
mod projection;

use projection::{Wire, WireRef};

use crate::{
    contact_payload_kind_label, ContactDeliveryError, ContactFrame, ContactMessage,
    ContactPayloadKind, CONTACT_SESSION_ID_BYTES, MAX_CONTACT_FRAME_CBOR_BYTES,
    MAX_CONTACT_MESSAGE_CBOR_BYTES,
};

const MAX_CONTACT_VERSION_BYTES: usize = 16;
const MAX_CONTACT_CONTENT_TYPE_BYTES: usize = 256;
const CBOR_READER_SCRATCH_BYTES: usize = 4_096;

/// Encode a complete contact message as deterministic CBOR bytes.
pub fn encode_contact_message_cbor(msg: &ContactMessage) -> Result<Vec<u8>, ContactDeliveryError> {
    validate_message_shape(msg)?;
    let proto = pb::ContactMessage {
        version: msg.version.clone().into(),
        kind: contact_payload_kind_label(msg.kind).into(),
        session_id: msg.session_id.clone().into(),
        session_transcript_sha256: msg.session_transcript_sha256.clone().into(),
        message_id: msg.message_id,
        content_type: msg.content_type.clone().map(Into::into),
        created_at: msg.created_at,
        expires_at: msg.expires_at,
        payload: msg.payload.clone().into(),
    };
    encode(
        &WireRef(&proto),
        MAX_CONTACT_MESSAGE_CBOR_BYTES,
        ContactDeliveryError::MessageTooLarge,
    )
    .map(|mut output| core::mem::take(&mut *output))
}

/// Decode a complete contact message from CBOR bytes.
pub fn decode_contact_message_cbor(bytes: &[u8]) -> Result<ContactMessage, ContactDeliveryError> {
    let mut proto = decode::<Wire<pb::ContactMessage>>(
        bytes,
        MAX_CONTACT_MESSAGE_CBOR_BYTES,
        ContactDeliveryError::MessageTooLarge,
    )?
    .0;
    let kind = [
        ContactPayloadKind::Engagement,
        ContactPayloadKind::Request,
        ContactPayloadKind::Response,
    ]
    .into_iter()
    .find(|kind| contact_payload_kind_label(*kind) == proto.kind.as_ref())
    .ok_or(ContactDeliveryError::Serialization)?;
    let message = ContactMessage {
        version: proto.version.as_ref().to_owned(),
        kind,
        session_id: take_octets(&mut proto.session_id),
        session_transcript_sha256: take_octets(&mut proto.session_transcript_sha256),
        message_id: proto.message_id,
        content_type: proto.content_type.as_deref().map(str::to_owned),
        created_at: proto.created_at,
        expires_at: proto.expires_at,
        payload: take_octets(&mut proto.payload),
    };
    validate_message_shape(&message)?;
    let canonical = Zeroizing::new(encode_contact_message_cbor(&message)?);
    if canonical.as_slice() != bytes {
        return Err(ContactDeliveryError::Serialization);
    }
    Ok(message)
}

/// Encode a single contact transport frame as CBOR bytes.
pub fn encode_contact_frame_cbor(frame: &ContactFrame) -> Result<Vec<u8>, ContactDeliveryError> {
    validate_frame_shape(frame)?;
    let proto = pb::ContactFrame {
        version: frame.version.clone().into(),
        session_id: frame.session_id.clone().into(),
        message_id: frame.message_id,
        seq: u32::from(frame.seq),
        total: u32::from(frame.total),
        chunk: frame.chunk.clone().into(),
    };
    encode(
        &WireRef(&proto),
        MAX_CONTACT_FRAME_CBOR_BYTES,
        ContactDeliveryError::FrameTooLarge,
    )
    .map(|mut output| core::mem::take(&mut *output))
}

/// Decode a single contact transport frame from CBOR bytes.
pub fn decode_contact_frame_cbor(bytes: &[u8]) -> Result<ContactFrame, ContactDeliveryError> {
    let mut proto = decode::<Wire<pb::ContactFrame>>(
        bytes,
        MAX_CONTACT_FRAME_CBOR_BYTES,
        ContactDeliveryError::FrameTooLarge,
    )?
    .0;
    let seq = u16::try_from(proto.seq).map_err(|_| ContactDeliveryError::Serialization)?;
    let total = u16::try_from(proto.total).map_err(|_| ContactDeliveryError::Serialization)?;
    let frame = ContactFrame {
        version: proto.version.as_ref().to_owned(),
        session_id: take_octets(&mut proto.session_id),
        message_id: proto.message_id,
        seq,
        total,
        chunk: take_octets(&mut proto.chunk),
    };
    validate_frame_shape(&frame)?;
    let canonical = Zeroizing::new(encode_contact_frame_cbor(&frame)?);
    if canonical.as_slice() != bytes {
        return Err(ContactDeliveryError::Serialization);
    }
    Ok(frame)
}

fn take_octets(field: &mut GuardedBytes) -> Vec<u8> {
    let mut bytes = core::mem::take(field).into_zeroizing();
    core::mem::take(&mut *bytes)
}

fn decode<T: DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
    limit_error: ContactDeliveryError,
) -> Result<T, ContactDeliveryError> {
    if bytes.len() > limit {
        return Err(limit_error);
    }
    let mut scratch = Zeroizing::new([0; CBOR_READER_SCRATCH_BYTES]);
    from_reader_with_buffer(bytes, &mut *scratch).map_err(|_| ContactDeliveryError::Serialization)
}

fn encode<T: Serialize>(
    value: &T,
    limit: usize,
    limit_error: ContactDeliveryError,
) -> Result<Zeroizing<Vec<u8>>, ContactDeliveryError> {
    let mut writer = BoundedWriter {
        output: Zeroizing::new(Vec::new()),
        limit,
        exhausted: false,
    };
    writer
        .output
        .try_reserve_exact(limit)
        .map_err(|_| ContactDeliveryError::Serialization)?;
    into_writer(value, &mut writer).map_err(|_| {
        if writer.exhausted {
            limit_error
        } else {
            ContactDeliveryError::Serialization
        }
    })?;
    Ok(writer.output)
}

struct BoundedWriter {
    output: Zeroizing<Vec<u8>>,
    limit: usize,
    exhausted: bool,
}

impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .output
            .len()
            .checked_add(bytes.len())
            .is_none_or(|length| length > self.limit)
        {
            self.exhausted = true;
            return Err(io::Error::other("contact CBOR output exceeds limit"));
        }
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn validate_message_shape(message: &ContactMessage) -> Result<(), ContactDeliveryError> {
    if message.version.is_empty()
        || message.version.len() > MAX_CONTACT_VERSION_BYTES
        || message.session_id.len() != CONTACT_SESSION_ID_BYTES
        || message.session_transcript_sha256.len() != 32
        || message.payload.len() > MAX_CONTACT_MESSAGE_CBOR_BYTES
        || message
            .content_type
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_CONTACT_CONTENT_TYPE_BYTES)
    {
        return Err(ContactDeliveryError::InvalidInput);
    }

    let content_type_bytes = message.content_type.as_ref().map_or(0, String::len);
    let owned_bytes = message
        .version
        .len()
        .checked_add(message.session_id.len())
        .and_then(|size| size.checked_add(message.session_transcript_sha256.len()))
        .and_then(|size| size.checked_add(content_type_bytes))
        .and_then(|size| size.checked_add(message.payload.len()))
        .ok_or(ContactDeliveryError::MessageTooLarge)?;
    if owned_bytes > MAX_CONTACT_MESSAGE_CBOR_BYTES {
        return Err(ContactDeliveryError::MessageTooLarge);
    }

    Ok(())
}

fn validate_frame_shape(frame: &ContactFrame) -> Result<(), ContactDeliveryError> {
    if frame.version.is_empty()
        || frame.version.len() > MAX_CONTACT_VERSION_BYTES
        || frame.session_id.len() != CONTACT_SESSION_ID_BYTES
        || frame.total == 0
    {
        return Err(ContactDeliveryError::InvalidInput);
    }

    let owned_bytes = frame
        .version
        .len()
        .checked_add(frame.session_id.len())
        .and_then(|size| size.checked_add(frame.chunk.len()))
        .ok_or(ContactDeliveryError::FrameTooLarge)?;
    if owned_bytes > MAX_CONTACT_FRAME_CBOR_BYTES {
        return Err(ContactDeliveryError::FrameTooLarge);
    }

    Ok(())
}
