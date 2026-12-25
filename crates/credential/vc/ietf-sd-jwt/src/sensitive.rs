// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_ssi_proto::generated::legacy_json::{LegacyJsonObject, LegacyJsonValue};
use zeroize::Zeroize;

pub(crate) const MAX_COMPACT_SD_JWT_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_SD_JWT_DISCLOSURES: usize = 256;
pub(crate) const MAX_SD_JWT_DISCLOSURE_BYTES: usize = 4096;
pub(crate) const MAX_SD_JWT_JSON_BYTES: usize = 3 * 1024 * 1024;
pub(crate) const MAX_SD_JWT_JSON_DEPTH: usize = 32;
pub(crate) const MAX_SD_JWT_JSON_NODES: usize = 16_384;
pub(crate) const MAX_SD_JWT_CONTAINER_ENTRIES: usize = 1024;
pub(crate) const MAX_SD_JWT_STRING_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SD_JWT_ISSUER_BYTES: usize = 4096;
pub(crate) const MAX_SD_JWT_SALT_BYTES: usize = 64;

pub(crate) fn compact_capacity(
    issuer_signed_jwt: &str,
    disclosures: &[String],
    kb_jwt: Option<&str>,
) -> Result<usize, crate::IetfSdJwtVcError> {
    use crate::IetfSdJwtVcError;
    crate::frame_compact_jwt::frame_compact_jwt(issuer_signed_jwt)?;
    if let Some(value) = kb_jwt {
        crate::frame_compact_jwt::frame_compact_jwt(value)?;
    }
    if disclosures.len() > MAX_SD_JWT_DISCLOSURES
        || disclosures
            .iter()
            .any(|value| value.is_empty() || value.len() > MAX_SD_JWT_DISCLOSURE_BYTES)
    {
        return Err(IetfSdJwtVcError::InvalidCompactFormat);
    }
    let mut total = issuer_signed_jwt
        .len()
        .checked_add(1)
        .ok_or(IetfSdJwtVcError::InvalidCompactFormat)?;
    for disclosure in disclosures {
        total = total
            .checked_add(disclosure.len())
            .and_then(|length| length.checked_add(1))
            .ok_or(IetfSdJwtVcError::InvalidCompactFormat)?;
    }
    if let Some(value) = kb_jwt {
        total = total
            .checked_add(value.len())
            .ok_or(IetfSdJwtVcError::InvalidCompactFormat)?;
    }
    if total > MAX_COMPACT_SD_JWT_BYTES {
        return Err(IetfSdJwtVcError::InvalidCompactFormat);
    }
    Ok(total)
}

pub(crate) fn json_value_within_limits(value: &LegacyJsonValue) -> bool {
    let mut nodes = 0usize;
    value.is_well_formed(u8::MAX, MAX_SD_JWT_JSON_NODES)
        && validate_json_value(value, 0, &mut nodes)
}

fn validate_json_value(value: &LegacyJsonValue, depth: usize, nodes: &mut usize) -> bool {
    if depth > MAX_SD_JWT_JSON_DEPTH {
        return false;
    }
    let Some(next_nodes) = nodes.checked_add(1) else {
        return false;
    };
    if next_nodes > MAX_SD_JWT_JSON_NODES {
        return false;
    }
    *nodes = next_nodes;

    match (value.as_str(), value.as_array(), value.as_object()) {
        (Some(text), _, _) => text.len() <= MAX_SD_JWT_STRING_BYTES,
        (_, Some(values), _) => {
            values.len() <= MAX_SD_JWT_CONTAINER_ENTRIES
                && values.iter().all(|item| {
                    depth
                        .checked_add(1)
                        .is_some_and(|next_depth| validate_json_value(item, next_depth, nodes))
                })
        }
        (_, _, Some(values)) => {
            values.len() <= MAX_SD_JWT_CONTAINER_ENTRIES
                && values.entries().all(|(key, item)| {
                    key.len() <= MAX_SD_JWT_STRING_BYTES
                        && depth
                            .checked_add(1)
                            .is_some_and(|next_depth| validate_json_value(item, next_depth, nodes))
                })
        }
        _ => value.is_null() || value.as_bool().is_some() || value.as_f64().is_some(),
    }
}

pub(crate) fn zeroize_json_value(value: &mut LegacyJsonValue) {
    value.zeroize();
}

pub(crate) fn zeroize_json_map(values: &mut LegacyJsonObject) {
    values.zeroize();
}

pub(crate) fn zeroize_json_btree(values: &mut BTreeMap<String, LegacyJsonValue>) {
    for (mut key, mut value) in core::mem::take(values) {
        key.zeroize();
        zeroize_json_value(&mut value);
    }
}

pub(crate) fn zeroize_strings(values: &mut Vec<String>) {
    for value in values.iter_mut() {
        value.zeroize();
    }
    values.clear();
}
