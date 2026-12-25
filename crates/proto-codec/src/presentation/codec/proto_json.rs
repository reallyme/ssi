// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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

include!("generated/proto_json_operations_api.rs");

fn proto_to_json_impl(presentation: &PbPresentation) -> Result<Zeroizing<String>, VpProtoError> {
    validate_proto_resource_limits(presentation)?;
    identity_core_primitives::encode_json::encode_guarded_json_text(
        presentation,
        MAX_PRESENTATION_PROTO_JSON_BYTES,
    )
    .map_err(|_| VpProtoError::JsonSerialize)
}

fn json_to_proto_impl(json: &str) -> Result<SensitivePresentationProto, VpProtoError> {
    if json.len() > MAX_PRESENTATION_PROTO_JSON_BYTES {
        return Err(VpProtoError::JsonTooLarge);
    }

    validate_json(json)?;
    let presentation: PbPresentation = buffa::DecodeOptions::new()
        .with_max_message_size(MAX_PRESENTATION_PROTO_JSON_BYTES)
        .decode_json_from_slice(json.as_bytes())
        .map_err(|_| VpProtoError::JsonDeserialize)?;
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

fn presentation_to_proto_json_impl(
    presentation: &Presentation,
) -> Result<Zeroizing<String>, VpProtoError> {
    validate_presentation_resource_limits(presentation)?;
    let proto = SensitivePresentationProto::new(presentation_to_proto(presentation)?);
    proto_to_json(proto.as_proto())
}

fn proto_json_to_presentation_impl(json: &str) -> Result<Presentation, VpProtoError> {
    let mut proto = json_to_proto(json)?;
    take_proto_into_presentation(proto.as_proto_mut())
}
