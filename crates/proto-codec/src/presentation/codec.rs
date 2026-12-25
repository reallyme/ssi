// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "mapping.rs"]
mod mapping;
#[path = "own_presentation_proto.rs"]
mod own_presentation_proto;
#[path = "codec/proto_json.rs"]
mod proto_json;

pub use mapping::{presentation_to_proto, proto_to_presentation};
pub use proto_json::{
    json_to_proto, presentation_to_proto_json, proto_json_to_presentation, proto_to_json,
};

use mapping::{take_proto_into_presentation, validate_presentation_semantics};
pub use own_presentation_proto::{zeroize_presentation_proto, SensitivePresentationProto};

use buffa::{DecodeOptions, Message};
use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;
use zeroize::Zeroizing;

use reallyme_ssi_proto::generated::proto::identity::presentation::v1::Presentation as PbPresentation;
use reallyme_vp_core::Presentation;

include!("generated/codec_symbols_api.rs");

const PRESENTATION_PROTO_RECURSION_LIMIT: u32 = 64;
const MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS: usize = 4_096;
const MAX_PRESENTATION_PROTO_JSON_NODES: usize = 65_536;

include!("generated/codec_models_api.rs");

include!("generated/codec_operations_api.rs");

fn encode_proto_impl(presentation: &PbPresentation) -> Result<Zeroizing<Vec<u8>>, VpProtoError> {
    validate_proto_resource_limits(presentation)?;
    let encoded = Zeroizing::new(presentation.encode_to_vec());
    if encoded.len() > MAX_PRESENTATION_PROTO_MESSAGE_BYTES {
        return Err(VpProtoError::MessageTooLarge);
    }

    Ok(encoded)
}

fn decode_proto_impl(bytes: &[u8]) -> Result<SensitivePresentationProto, VpProtoError> {
    if bytes.len() > MAX_PRESENTATION_PROTO_MESSAGE_BYTES {
        return Err(VpProtoError::MessageTooLarge);
    }

    let presentation = DecodeOptions::new()
        .with_recursion_limit(PRESENTATION_PROTO_RECURSION_LIMIT)
        .with_max_message_size(MAX_PRESENTATION_PROTO_MESSAGE_BYTES)
        .reject_unknown_fields()
        .decode_from_slice(bytes)
        .map_err(|_| VpProtoError::Decode)?;
    let sensitive = SensitivePresentationProto::new(presentation);
    validate_proto_resource_limits(sensitive.as_proto())?;
    Ok(sensitive)
}

fn encode_presentation_proto_impl(
    presentation: &Presentation,
) -> Result<Zeroizing<Vec<u8>>, VpProtoError> {
    validate_presentation_resource_limits(presentation)?;
    let proto = SensitivePresentationProto::new(presentation_to_proto(presentation)?);
    encode_proto(proto.as_proto())
}

fn decode_presentation_proto_impl(bytes: &[u8]) -> Result<Presentation, VpProtoError> {
    let mut proto = decode_proto(bytes)?;
    take_proto_into_presentation(proto.as_proto_mut())
}

fn encode_presentation_proto_brotli_impl(
    presentation: &Presentation,
) -> Result<Zeroizing<Vec<u8>>, VpProtoError> {
    let proto = encode_presentation_proto(presentation)?;
    let compressed = reallyme_compression_brotli::brotli_compress(&proto)
        .map_err(|_| VpProtoError::Compression)?;
    Ok(compressed)
}

fn decode_presentation_proto_brotli_impl(bytes: &[u8]) -> Result<Presentation, VpProtoError> {
    let proto = reallyme_compression_brotli::brotli_decompress_with_limit(
        bytes,
        MAX_PRESENTATION_PROTO_MESSAGE_BYTES,
    )
    .map_err(|error| match error {
        reallyme_compression_brotli::BrotliError::OutputTooLarge => VpProtoError::MessageTooLarge,
        reallyme_compression_brotli::BrotliError::CompressionFailed
        | reallyme_compression_brotli::BrotliError::DecompressionFailed
        | reallyme_compression_brotli::BrotliError::TrailingData
        | reallyme_compression_brotli::BrotliError::WindowTooLarge => VpProtoError::Decompression,
        _ => VpProtoError::Decompression,
    })?;
    let proto = Zeroizing::new(proto);
    decode_presentation_proto(&proto)
}

fn validate_presentation_resource_limits(presentation: &Presentation) -> Result<(), VpProtoError> {
    validate_presentation_semantics(presentation)?;
    if let Presentation::Mdoc(mdoc) = presentation {
        if mdoc.device_response.len() > MAX_MDOC_DEVICE_RESPONSE_BYTES {
            return Err(VpProtoError::MdocDeviceResponseTooLarge);
        }
    }
    Ok(())
}

fn validate_proto_resource_limits(presentation_model: &PbPresentation) -> Result<(), VpProtoError> {
    if let Some(presentation::Kind::Mdoc(mdoc)) = presentation_model.kind.as_ref() {
        if mdoc.device_response.len() > MAX_MDOC_DEVICE_RESPONSE_BYTES {
            return Err(VpProtoError::MdocDeviceResponseTooLarge);
        }
    }
    Ok(())
}

impl From<VpProtoError> for IdentityCoreErrorReason {
    fn from(error: VpProtoError) -> Self {
        match error {
            VpProtoError::Decode
            | VpProtoError::InvalidBytesLen
            | VpProtoError::InvalidEnumValue
            | VpProtoError::JsonDeserialize
            | VpProtoError::Decompression => Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
            VpProtoError::Encode | VpProtoError::JsonSerialize | VpProtoError::Compression => {
                Self::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED
            }
            VpProtoError::MissingField => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_INVALID_RESPONSE
            }
            VpProtoError::InconsistentDisclosure => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_DISCLOSURE_MODE
            }
            VpProtoError::MessageTooLarge
            | VpProtoError::MdocDeviceResponseTooLarge
            | VpProtoError::JsonTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}
