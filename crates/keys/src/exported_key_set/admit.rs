// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::json::{decode, CodecJsonLimits};

use super::{
    ExportedKeySet, ExportedPrivateKey, KeySetError, Kind, LegacyJsonObject, LegacyJsonValue,
    MAX_DOCUMENT_BYTES, MAX_EXPORTED_KEY_ENTRIES, MAX_EXPORTED_PRIVATE_KEY_BYTES,
    MAX_EXPORTED_PUBLIC_KEY_BYTES, MAX_VERIFICATION_METHOD_ID_BYTES, PRIVATE_MEMBER, PUBLIC_MEMBER,
};

const INVALID: KeySetError = KeySetError::InvalidPortableKeySetEncoding;

fn object(value: &LegacyJsonValue) -> Result<&LegacyJsonObject, KeySetError> {
    match value.kind.as_ref() {
        Some(Kind::ObjectValue(object)) => Ok(object),
        _ => Err(INVALID),
    }
}

pub(super) fn decode_key_set(input: &str) -> Result<ExportedKeySet, KeySetError> {
    let size = |value| u64::try_from(value).map_err(|_| INVALID);
    // The only containers are the root and the two maps. Reject duplicate
    // decoded identifiers before projecting into an ordered map.
    let nodes = MAX_EXPORTED_KEY_ENTRIES
        .checked_mul(2)
        .and_then(|entries| entries.checked_add(3))
        .ok_or(INVALID)?;
    let limits = CodecJsonLimits::default()
        .with_input_bytes(size(MAX_DOCUMENT_BYTES)?)
        .with_total_string_bytes(size(MAX_DOCUMENT_BYTES)?)
        .with_string_bytes(size(MAX_EXPORTED_PUBLIC_KEY_BYTES)?)
        .with_container_entries(size(MAX_EXPORTED_KEY_ENTRIES)?)
        .with_nesting_depth(2)
        .with_nodes(size(nodes)?)
        .with_work_bytes(1_073_741_824);
    let decoded = decode(input.as_bytes(), Some(&limits)).map_err(|_| INVALID)?;
    let document = LegacyJsonValue::try_from(&decoded).map_err(|_| INVALID)?;
    let fields = object(&document)?;
    if fields.members.len() != 2 {
        return Err(INVALID);
    }
    let mut output = ExportedKeySet {
        private: Default::default(),
        public: Default::default(),
    };
    for field in &fields.members {
        let private = match field.name.as_str() {
            PRIVATE_MEMBER => true,
            PUBLIC_MEMBER => false,
            _ => return Err(INVALID),
        };
        let members = object(&field.value)?;
        for member in &members.members {
            let id = member.name.as_str();
            let Some(Kind::StringValue(value)) = member.value.kind.as_ref() else {
                return Err(INVALID);
            };
            if id.len() > MAX_VERIFICATION_METHOD_ID_BYTES {
                return Err(INVALID);
            }
            if private {
                if value.len() > MAX_EXPORTED_PRIVATE_KEY_BYTES {
                    return Err(INVALID);
                }
                output.private.insert(
                    id.to_owned(),
                    ExportedPrivateKey::new(value.as_str().to_owned()),
                );
            } else {
                output
                    .public
                    .insert(id.to_owned(), value.as_str().to_owned());
            }
        }
    }
    Ok(output)
}
