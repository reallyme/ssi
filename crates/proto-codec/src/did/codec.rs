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

include!("generated/codec_symbols_api.rs");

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

include!("generated/codec_models_api.rs");

include!("generated/codec_operations_api.rs");

fn encode_proto_impl(doc: &PbDIDDocument) -> Result<Vec<u8>, DidProtoCodecError> {
    let size =
        usize::try_from(doc.encoded_len()).map_err(|_| DidProtoCodecError::MessageTooLarge)?;
    if size > MAX_DID_PROTO_MESSAGE_BYTES {
        return Err(DidProtoCodecError::MessageTooLarge);
    }
    doc.try_encode_to_vec()
        .map_err(|_| DidProtoCodecError::EncodeFailed)
}

fn decode_proto_impl(bytes: &[u8]) -> Result<PbDIDDocument, DidProtoCodecError> {
    let mut document = decode_legacy_document(bytes)?;
    Ok(core::mem::take(&mut *document))
}

fn decode_sensitive_proto_impl(bytes: &[u8]) -> Result<SensitiveDidProto, DidProtoCodecError> {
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

fn decode_sensitive_did_document_impl(
    bytes: &[u8],
) -> Result<SensitiveDidDocument, DidProtoCodecError> {
    let document = decode_legacy_document(bytes)?;
    proto_to_sensitive_json(&document)
}

fn proto_to_sensitive_json_impl(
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
            | DidProtoCodecError::UnsupportedProof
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
