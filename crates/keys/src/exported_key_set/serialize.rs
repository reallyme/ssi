// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    ExportedKeySet, KeySetError, Kind, LegacyJsonMember, LegacyJsonObject, LegacyJsonValue,
    MAX_EXPORTED_KEY_ENTRIES, MAX_EXPORTED_PRIVATE_KEY_BYTES, MAX_EXPORTED_PUBLIC_KEY_BYTES,
    MAX_VERIFICATION_METHOD_ID_BYTES, PRIVATE_MEMBER, PUBLIC_MEMBER,
};

// Bound worst-case escaping before constructing a second graph. Buffa
// separately checks the exact document size before allocating output.
const MAX_EXPORTED_KEY_SET_JSON_BYTES: usize = 64 * 1_024 * 1_024;

pub(super) fn project(exported: &ExportedKeySet) -> Result<LegacyJsonValue, KeySetError> {
    exported_json_capacity(exported)?;
    let mut root = LegacyJsonObject::default();
    root.members
        .try_reserve_exact(2)
        .map_err(|_| KeySetError::SerializationFailed)?;
    root.members.push(project_map(
        PRIVATE_MEMBER,
        exported
            .private
            .iter()
            .map(|(id, key)| (id.as_str(), key.as_str())),
    )?);
    root.members.push(project_map(
        PUBLIC_MEMBER,
        exported
            .public
            .iter()
            .map(|(id, key)| (id.as_str(), key.as_str())),
    )?);
    Ok(LegacyJsonValue::default().with_kind(Kind::ObjectValue(Box::new(root))))
}

// Both maps are required even when empty. Retain the source BTreeMap's
// order and use descriptor names for the two outer members.
fn project_map<'a>(
    name: &str,
    entries: impl ExactSizeIterator<Item = (&'a str, &'a str)>,
) -> Result<LegacyJsonMember, KeySetError> {
    let mut map = LegacyJsonObject::default();
    map.members
        .try_reserve_exact(entries.len())
        .map_err(|_| KeySetError::SerializationFailed)?;
    for (id, key) in entries {
        let value = LegacyJsonValue::default().with_kind(Kind::StringValue(key.to_owned().into()));
        map.members.push(
            LegacyJsonMember::default()
                .with_name(id.to_owned())
                .with_value(value),
        );
    }
    let value = LegacyJsonValue::default().with_kind(Kind::ObjectValue(Box::new(map)));
    Ok(LegacyJsonMember::default()
        .with_name(name.to_owned())
        .with_value(value))
}

fn exported_json_capacity(exported: &ExportedKeySet) -> Result<usize, crate::KeySetError> {
    if exported.private.len() > MAX_EXPORTED_KEY_ENTRIES
        || exported.public.len() > MAX_EXPORTED_KEY_ENTRIES
    {
        return Err(crate::KeySetError::SerializationFailed);
    }
    let mut capacity = 32_usize;
    for (identifier, private_key) in &exported.private {
        if identifier.len() > MAX_VERIFICATION_METHOD_ID_BYTES
            || private_key.as_str().len() > MAX_EXPORTED_PRIVATE_KEY_BYTES
        {
            return Err(crate::KeySetError::SerializationFailed);
        }
        capacity = add_json_string_capacity(capacity, identifier)?;
        capacity = add_json_string_capacity(capacity, private_key.as_str())?;
        capacity = capacity
            .checked_add(2)
            .ok_or(crate::KeySetError::SerializationFailed)?;
    }
    for (identifier, public_key) in &exported.public {
        if identifier.len() > MAX_VERIFICATION_METHOD_ID_BYTES
            || public_key.len() > MAX_EXPORTED_PUBLIC_KEY_BYTES
        {
            return Err(crate::KeySetError::SerializationFailed);
        }
        capacity = add_json_string_capacity(capacity, identifier)?;
        capacity = add_json_string_capacity(capacity, public_key)?;
        capacity = capacity
            .checked_add(2)
            .ok_or(crate::KeySetError::SerializationFailed)?;
    }
    if capacity > MAX_EXPORTED_KEY_SET_JSON_BYTES {
        return Err(crate::KeySetError::SerializationFailed);
    }
    Ok(capacity)
}

fn add_json_string_capacity(capacity: usize, value: &str) -> Result<usize, crate::KeySetError> {
    let escaped = value
        .len()
        .checked_mul(6)
        .and_then(|length| length.checked_add(2))
        .ok_or(crate::KeySetError::SerializationFailed)?;
    capacity
        .checked_add(escaped)
        .ok_or(crate::KeySetError::SerializationFailed)
}
