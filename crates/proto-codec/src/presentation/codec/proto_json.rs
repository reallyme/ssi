// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::Write;
use zeroize::Zeroizing;

#[path = "json_limits.rs"]
mod json_limits;
use json_limits::validate_json;

use super::{
    encode_proto, presentation_to_proto, take_proto_into_presentation,
    validate_presentation_resource_limits, validate_proto_resource_limits, PbPresentation,
    Presentation, SensitivePresentationProto, VpProtoError, MAX_PRESENTATION_PROTO_JSON_BYTES,
    MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS, MAX_PRESENTATION_PROTO_JSON_NODES,
};

/// Serialize the generated protobuf message using Buffa's protobuf JSON rules.
pub fn proto_to_json(presentation: &PbPresentation) -> Result<Zeroizing<String>, VpProtoError> {
    validate_proto_resource_limits(presentation)?;
    let mut writer = BoundedJsonWriter::new(MAX_PRESENTATION_PROTO_JSON_BYTES);
    serde_json::to_writer(&mut writer, presentation).map_err(|_| VpProtoError::JsonSerialize)?;
    writer.into_string()
}

struct BoundedJsonWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl BoundedJsonWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(limit)),
            limit,
        }
    }

    fn into_string(mut self) -> Result<Zeroizing<String>, VpProtoError> {
        match String::from_utf8(core::mem::take(&mut *self.bytes)) {
            Ok(value) => Ok(Zeroizing::new(value)),
            Err(error) => {
                let mut bytes = error.into_bytes();
                zeroize::Zeroize::zeroize(&mut bytes);
                Err(VpProtoError::JsonSerialize)
            }
        }
    }
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let new_len = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| std::io::Error::other("JSON output limit exceeded"))?;
        if new_len > self.limit {
            return Err(std::io::Error::other("JSON output limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Deserialize a generated protobuf message using Buffa's protobuf JSON rules.
pub fn json_to_proto(json: &str) -> Result<SensitivePresentationProto, VpProtoError> {
    if json.len() > MAX_PRESENTATION_PROTO_JSON_BYTES {
        return Err(VpProtoError::JsonTooLarge);
    }

    validate_json(json)?;
    let presentation: PbPresentation =
        serde_json::from_str(json).map_err(|_| VpProtoError::JsonDeserialize)?;
    let sensitive = SensitivePresentationProto::new(presentation);
    validate_presentation_profile(sensitive.as_proto())?;
    let encoded = encode_proto(sensitive.as_proto())?;
    drop(encoded);
    Ok(sensitive)
}

fn validate_presentation_profile(presentation: &PbPresentation) -> Result<(), VpProtoError> {
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation::Kind;

    let kind = presentation
        .kind
        .as_ref()
        .ok_or(VpProtoError::JsonDeserialize)?;
    if let Kind::Zk(zk) = kind {
        if zk.additional_profile.is_some()
            && (zk.freshness.is_set()
                || zk.credential.is_set()
                || !zk.disclosures.is_empty()
                || zk.zk_proof.is_set()
                || zk.qeaa.is_set())
        {
            return Err(VpProtoError::JsonDeserialize);
        }
    }
    Ok(())
}

/// Serialize a Rust VP model through the generated protobuf JSON mapping.
pub fn presentation_to_proto_json(
    presentation: &Presentation,
) -> Result<Zeroizing<String>, VpProtoError> {
    validate_presentation_resource_limits(presentation)?;
    let proto = SensitivePresentationProto::new(presentation_to_proto(presentation)?);
    proto_to_json(proto.as_proto())
}

/// Deserialize Buffa protobuf JSON into the Rust VP model.
pub fn proto_json_to_presentation(json: &str) -> Result<Presentation, VpProtoError> {
    let mut proto = json_to_proto(json)?;
    take_proto_into_presentation(proto.as_proto_mut())
}
