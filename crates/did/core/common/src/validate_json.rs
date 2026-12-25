// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate untrusted JSON before a last-member-wins value parser can erase ambiguity.

use reallyme_codec::json::{decode, CodecJsonLimits};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use thiserror::Error;

const MAX_BYTES: u64 = 1_048_576;
const MAX_DEPTH: u64 = 32;
const MAX_NODES: u64 = 16_384;
// Codec charges each nested scan and member-name comparison. Leave room
// for a full-sized innermost string without making work unbounded.
const MAX_WORK_BYTES: u64 = 67_108_864;

include!("generated/validate_json_models_api.rs");

include!("generated/validate_json_methods_api.rs");

impl JsonBoundaryError {
    const fn invalid_document_impl() -> Self {
        Self {
            reason: JsonBoundaryErrorReason::InvalidDocument,
        }
    }
}

include!("generated/validate_json_operations_api.rs");

fn validate_json_impl(bytes: &[u8]) -> Result<(), JsonBoundaryError> {
    decode(bytes, Some(&limits()))
        .map(drop)
        .map_err(|_| JsonBoundaryError::invalid_document())
}

fn decode_guarded_json_impl(bytes: &[u8]) -> Result<LegacyJsonValue, JsonBoundaryError> {
    let decoded =
        decode(bytes, Some(&limits())).map_err(|_| JsonBoundaryError::invalid_document())?;
    LegacyJsonValue::try_from(&decoded).map_err(|_| JsonBoundaryError::invalid_document())
}

fn decode_ordered_document_impl(bytes: &[u8]) -> Result<LegacyJsonValue, JsonBoundaryError> {
    let mut document = decode_guarded_json(bytes)?;
    sort_document(&mut document)?;
    Ok(document)
}

// Only traverse trees bounded by Codec. Move members between wiping owners
// through sorted references so object equality is independent of input order.
fn sort_document(value: &mut LegacyJsonValue) -> Result<(), JsonBoundaryError> {
    use reallyme_ssi_proto::generated::legacy_json::legacy_json_value::Kind;
    match value.kind.as_mut() {
        Some(Kind::ArrayValue(array)) => {
            for child in &mut array.values {
                sort_document(child)?;
            }
        }
        Some(Kind::ObjectValue(object)) => {
            let mut ordered = Vec::new();
            let mut members = core::mem::take(&mut object.members);
            ordered
                .try_reserve_exact(members.len())
                .map_err(|_| JsonBoundaryError::invalid_document())?;
            object
                .members
                .try_reserve_exact(members.len())
                .map_err(|_| JsonBoundaryError::invalid_document())?;
            ordered.extend(members.iter_mut());
            ordered.sort_unstable_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
            for member in ordered {
                sort_document(
                    member
                        .value
                        .as_option_mut()
                        .ok_or_else(JsonBoundaryError::invalid_document)?,
                )?;
                object.members.push(core::mem::take(member));
            }
        }
        None => return Err(JsonBoundaryError::invalid_document()),
        _ => {}
    }
    Ok(())
}

fn limits() -> CodecJsonLimits {
    // Nodes already cap collection size. Set the per-container ceiling
    // explicitly so the shared default does not reject wide DID documents.
    CodecJsonLimits::default()
        .with_input_bytes(MAX_BYTES)
        .with_total_string_bytes(MAX_BYTES)
        .with_string_bytes(MAX_BYTES)
        .with_nesting_depth(MAX_DEPTH)
        .with_nodes(MAX_NODES)
        .with_container_entries(MAX_NODES)
        .with_work_bytes(MAX_WORK_BYTES)
}

#[cfg(test)]
#[path = "validate_json_tests.rs"]
mod tests;
