// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::json::{decode, CodecErrorReason as Reason, CodecJsonLimits, CodecJsonValue};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;

use super::super::PRESENTATION_PROTO_RECURSION_LIMIT;
use super::{
    VpProtoError, MAX_PRESENTATION_PROTO_JSON_BYTES, MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS,
    MAX_PRESENTATION_PROTO_JSON_NODES,
};

/// Codec rejects duplicate decoded member names, including in arbitrary
/// protobuf map values. Retain its wiping owner throughout shape validation.
pub(super) fn validate_json(input: &str) -> Result<(), VpProtoError> {
    let size = |limit| u64::try_from(limit).map_err(|_| VpProtoError::JsonTooLarge);
    let bytes = size(MAX_PRESENTATION_PROTO_JSON_BYTES)?;
    let limits = CodecJsonLimits::default()
        .with_input_bytes(bytes)
        .with_string_bytes(bytes)
        .with_total_string_bytes(bytes)
        .with_nodes(size(MAX_PRESENTATION_PROTO_JSON_NODES)?)
        .with_container_entries(size(MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS)?)
        .with_nesting_depth(u64::from(PRESENTATION_PROTO_RECURSION_LIMIT))
        .with_work_bytes(268_435_456);
    let document =
        decode(input.as_bytes(), Some(&limits)).map_err(|error| match error.reason() {
            Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_INPUT_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT => {
                VpProtoError::JsonTooLarge
            }
            _ => VpProtoError::JsonDeserialize,
        })?;
    validate_shape(
        document
            .value
            .as_option()
            .ok_or(VpProtoError::JsonDeserialize)?,
        Scope::Presentation,
    )
}

fn validate_shape(value: &CodecJsonValue, scope: Scope) -> Result<(), VpProtoError> {
    match value.kind.as_ref().ok_or(VpProtoError::JsonDeserialize)? {
        Kind::ArrayValue(array) => {
            let item_scope = match scope {
                Scope::Other => Scope::Other,
                Scope::DisclosureList => Scope::Disclosure,
                _ => return Err(VpProtoError::JsonDeserialize),
            };
            for item in &array.values {
                validate_shape(item, item_scope)?;
            }
        }
        Kind::ObjectValue(object) => {
            let mut has_profile = false;
            for member in &object.members {
                let child = scope.child(member.name.as_str());
                has_profile |= scope == Scope::Zk && child == Scope::ZkProfile;
                validate_shape(
                    member
                        .value
                        .as_option()
                        .ok_or(VpProtoError::JsonDeserialize)?,
                    child,
                )?;
            }
            if (scope == Scope::Presentation || has_profile) && object.members.len() != 1 {
                return Err(VpProtoError::JsonDeserialize);
            }
        }
        Kind::NullValue(_) if scope == Scope::NullableObject => {}
        _ if scope == Scope::Other => {}
        _ => return Err(VpProtoError::JsonDeserialize),
    }
    Ok(())
}

// The generated decoder owns field names, aliases, value types and unknown
// fields. These rules preserve the stricter presentation profile shapes where
// ProtoJSON or Serde would also accept null or positional message arrays.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Scope {
    Presentation,
    Zk,
    ZkProfile,
    Credential,
    Proof,
    DisclosureList,
    Disclosure,
    Object,
    NullableObject,
    Other,
}

impl Scope {
    fn child(self, field: &str) -> Self {
        match (self, field) {
            (Self::Presentation, "zk") => Self::Zk,
            (Self::Presentation, _) => Self::Object,
            (Self::Zk, "persona" | "commonRoot" | "common_root") => Self::ZkProfile,
            (Self::Zk, "credential") => Self::Credential,
            (Self::Zk, "zkProof" | "zk_proof") => Self::Proof,
            (Self::Zk, "qeaa") => Self::NullableObject,
            (Self::Zk | Self::ZkProfile, "freshness")
            | (Self::ZkProfile, "prepared")
            | (Self::Credential, "status")
            | (Self::Proof, "publicInputs" | "public_inputs")
            | (Self::Disclosure, "range" | "set") => Self::Object,
            (Self::Zk | Self::ZkProfile, "disclosures") => Self::DisclosureList,
            _ => Self::Other,
        }
    }
}
