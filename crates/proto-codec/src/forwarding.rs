// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use buffa::sensitive::{GuardedOwnedView, GuardedViewError};
use buffa::{DecodeError, DecodeOptions, ViewLifetimeParametric, ViewReborrow, MAX_MESSAGE_BYTES};
use reallyme_ssi_proto::generated::guarded_did::DIDDocumentView;
use reallyme_ssi_proto::generated::proto::identity::{
    credential::v1::CredentialEnvelopeView,
    presentation::v1::{presentation::KindView, PresentationView},
    status::v1::StatusListView,
};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::{
    did::did_document_decode_options,
    presentation::{MAX_MDOC_DEVICE_RESPONSE_BYTES, MAX_PRESENTATION_PROTO_MESSAGE_BYTES},
};

const FORWARDING_RECURSION_LIMIT: u32 = 64;

include!("generated/forwarding_models_api.rs");

include!("generated/forwarding_boundary_api.rs");

impl<V: ViewReborrow> ForwardedProtobuf<V> {
    fn as_bytes_impl(&self) -> &[u8] {
        self.0.bytes()
    }
}

impl<V> fmt::Debug for ForwardedProtobuf<V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ForwardedProtobuf([REDACTED])")
    }
}

impl<V: ZeroizeOnDrop> ZeroizeOnDrop for ForwardedProtobuf<V> {}

include!("generated/forwarding_operations_api.rs");

fn retain_presentation_impl(
    bytes: &[u8],
) -> Result<ForwardedProtobuf<PresentationView<'static>>, ProtobufForwardingError> {
    let frame = retain::<PresentationView<'static>>(bytes, MAX_PRESENTATION_PROTO_MESSAGE_BYTES)?;
    if let Some(KindView::Mdoc(mdoc)) = frame.0.view().kind.as_ref() {
        if mdoc.device_response.len() > MAX_MDOC_DEVICE_RESPONSE_BYTES {
            return Err(ProtobufForwardingError::ResourceLimit);
        }
    }
    Ok(frame)
}

fn retain_credential_envelope_impl(
    bytes: &[u8],
    max_message_bytes: usize,
) -> Result<ForwardedProtobuf<CredentialEnvelopeView<'static>>, ProtobufForwardingError> {
    retain(bytes, max_message_bytes)
}

fn retain_status_list_impl(
    bytes: &[u8],
    max_message_bytes: usize,
) -> Result<ForwardedProtobuf<StatusListView<'static>>, ProtobufForwardingError> {
    retain(bytes, max_message_bytes)
}

fn retain_did_document_impl(
    bytes: &[u8],
) -> Result<ForwardedProtobuf<DIDDocumentView<'static>>, ProtobufForwardingError> {
    retain_with_options(bytes, &did_document_decode_options())
}

fn retain<V: ViewLifetimeParametric + ZeroizeOnDrop>(
    bytes: &[u8],
    max_message_bytes: usize,
) -> Result<ForwardedProtobuf<V>, ProtobufForwardingError> {
    let protobuf_limit = usize::try_from(MAX_MESSAGE_BYTES).unwrap_or(usize::MAX);
    // Unknown fields remain in the original backing allocation. Eager decode
    // checks their framing alongside known fields without copying them out.
    let options = DecodeOptions::new()
        .with_max_message_size(max_message_bytes.min(protobuf_limit))
        .with_recursion_limit(FORWARDING_RECURSION_LIMIT);
    retain_with_options(bytes, &options)
}

fn retain_with_options<V: ViewLifetimeParametric + ZeroizeOnDrop>(
    bytes: &[u8],
    options: &DecodeOptions,
) -> Result<ForwardedProtobuf<V>, ProtobufForwardingError> {
    GuardedOwnedView::decode(bytes, options)
        .map(ForwardedProtobuf)
        .map_err(|error| match error {
            GuardedViewError::SizeLimit
            | GuardedViewError::Decode(
                DecodeError::MessageTooLarge
                | DecodeError::ElementMemoryLimitExceeded
                | DecodeError::RecursionLimitExceeded,
            ) => ProtobufForwardingError::ResourceLimit,
            GuardedViewError::Allocation => ProtobufForwardingError::Allocation,
            _ => ProtobufForwardingError::InvalidWire,
        })
}
