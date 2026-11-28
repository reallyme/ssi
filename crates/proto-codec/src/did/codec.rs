// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "json_to_proto.rs"]
mod json_to_proto;
#[path = "proto_to_json.rs"]
mod proto_to_json;
#[path = "sensitive_document.rs"]
mod sensitive_document;

/// Field-level mappings between JSON DID structs and protobuf messages.
#[path = "mapping/mod.rs"]
pub mod mapping;

pub use json_to_proto::json_to_proto;
pub use proto_to_json::proto_to_json;
pub use sensitive_document::SensitiveDidDocument;

pub use identity_core_primitives::algorithm_map::{
    alg_str_to_alg, alg_to_did_alg_str, alg_to_vc_alg_str,
};

use buffa::{DecodeOptions, Message, MessageView};
use reallyme_ssi_proto::generated::proto::meid::did::v1::{
    DIDDocument as PbDIDDocument, DIDDocumentView,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;
use zeroize::Zeroizing;

/// Guarded owned protobuf document generated from the canonical did:me schema.
pub use reallyme_ssi_proto::generated::guarded_did::DIDDocument as SensitiveDidProto;

/// Maximum accepted or generated DID document protobuf size.
///
/// The limit is enforced before decoding so hostile length-delimited fields
/// cannot force allocation beyond this codec's resource budget.
pub const MAX_DID_PROTO_MESSAGE_BYTES: usize = 1_048_576;

/// Maximum protobuf nesting depth accepted for DID documents.
///
/// DID documents embed `google.protobuf.Value` trees for controllers and
/// service endpoints; this bound prevents deeply nested hostile values from
/// exhausting the decoder stack.
const DID_PROTO_RECURSION_LIMIT: u32 = 32;

pub(crate) fn did_document_decode_options() -> DecodeOptions {
    DecodeOptions::new()
        .with_recursion_limit(DID_PROTO_RECURSION_LIMIT)
        .with_max_message_size(MAX_DID_PROTO_MESSAGE_BYTES)
}

/// Error type for DID protobuf transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DidProtoCodecError {
    /// A protobuf message could not be encoded.
    #[error("DID protobuf encode failed")]
    EncodeFailed,
    /// A protobuf message could not be decoded.
    #[error("DID protobuf decode failed")]
    DecodeFailed,
    /// The protobuf representation exceeded the public codec resource limit.
    #[error("DID protobuf exceeds configured limit")]
    MessageTooLarge,
    /// A base64url field was malformed.
    #[error("DID protobuf base64url field is invalid")]
    InvalidBase64Url,
    /// A required DID document field was absent.
    #[error("DID protobuf document is missing a required field")]
    MissingRequiredField,
    /// A string algorithm could not be mapped to the crypto protobuf contract.
    #[error("DID protobuf algorithm is unsupported")]
    UnsupportedAlgorithm,
    /// A google.protobuf.Value did not match the supported DID controller model.
    #[error("DID protobuf controller value is invalid")]
    InvalidController,
    /// A google.protobuf.Value service endpoint was outside the supported JSON model.
    #[error("DID protobuf service endpoint is invalid")]
    InvalidServiceEndpoint,
    /// A domain verification method or binding was invalid.
    #[error("DID protobuf domain verification is invalid")]
    InvalidDomainVerification,
}

/// Encode a did:me protobuf DID document to wire bytes.
pub fn encode_proto(doc: &PbDIDDocument) -> Result<Vec<u8>, DidProtoCodecError> {
    let size =
        usize::try_from(doc.encoded_len()).map_err(|_| DidProtoCodecError::MessageTooLarge)?;
    if size > MAX_DID_PROTO_MESSAGE_BYTES {
        return Err(DidProtoCodecError::MessageTooLarge);
    }
    doc.try_encode_to_vec()
        .map_err(|_| DidProtoCodecError::EncodeFailed)
}

/// Decode wire bytes into a did:me protobuf DID document.
///
/// Decoding is bounded by [`MAX_DID_PROTO_MESSAGE_BYTES`], a fixed nesting
/// depth, and rejects unknown fields.
pub fn decode_proto(bytes: &[u8]) -> Result<PbDIDDocument, DidProtoCodecError> {
    let mut document = decode_legacy_document(bytes)?;
    Ok(core::mem::take(&mut *document))
}

/// Decode a strict did:me wire document into generated wipe-owning fields.
pub fn decode_sensitive_proto(bytes: &[u8]) -> Result<SensitiveDidProto, DidProtoCodecError> {
    if bytes.len() > MAX_DID_PROTO_MESSAGE_BYTES {
        return Err(DidProtoCodecError::MessageTooLarge);
    }
    did_document_decode_options()
        .reject_unknown_fields()
        .decode_from_slice(bytes)
        .map_err(|_| DidProtoCodecError::DecodeFailed)
}

fn decode_legacy_document(bytes: &[u8]) -> Result<Zeroizing<PbDIDDocument>, DidProtoCodecError> {
    if bytes.len() > MAX_DID_PROTO_MESSAGE_BYTES {
        return Err(DidProtoCodecError::MessageTooLarge);
    }
    let options = did_document_decode_options().reject_unknown_fields();
    // Admit the whole frame while fields still borrow the input. This also
    // resolves duplicate singular fields before materializing their contents.
    let view = options
        .decode_view::<DIDDocumentView<'_>>(bytes)
        .map_err(|_| DidProtoCodecError::DecodeFailed)?;
    MessageView::to_owned_message(&view)
        .map(Zeroizing::new)
        .map_err(|_| DidProtoCodecError::DecodeFailed)
}

/// Decode a strict did:me wire document into a zeroizing DID domain owner.
pub fn decode_sensitive_did_document(
    bytes: &[u8],
) -> Result<SensitiveDidDocument, DidProtoCodecError> {
    let document = decode_legacy_document(bytes)?;
    proto_to_sensitive_json(&document)
}

/// Convert an authoritative did:me protobuf document into a non-cloneable,
/// zeroizing domain owner for validation and dispatch paths.
pub fn proto_to_sensitive_json(
    document: &PbDIDDocument,
) -> Result<SensitiveDidDocument, DidProtoCodecError> {
    proto_to_json(document).map(SensitiveDidDocument::from_document)
}

impl From<DidProtoCodecError> for IdentityCoreErrorReason {
    fn from(error: DidProtoCodecError) -> Self {
        match error {
            DidProtoCodecError::EncodeFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED
            }
            DidProtoCodecError::DecodeFailed | DidProtoCodecError::InvalidBase64Url => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
            }
            DidProtoCodecError::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            DidProtoCodecError::MessageTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            DidProtoCodecError::InvalidServiceEndpoint => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_SERVICE
            }
            DidProtoCodecError::MissingRequiredField
            | DidProtoCodecError::InvalidController
            | DidProtoCodecError::InvalidDomainVerification => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
        }
    }
}

#[cfg(test)]
#[path = "mod_proto_error_tests.rs"]
mod proto_error_tests;
