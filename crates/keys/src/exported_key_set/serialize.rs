// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::Write;

use serde::Serialize;

use super::KeySetExport;
use zeroize::{Zeroize, Zeroizing};

use super::{
    ExportedKeySet, MAX_EXPORTED_KEY_ENTRIES, MAX_EXPORTED_PRIVATE_KEY_BYTES,
    MAX_EXPORTED_PUBLIC_KEY_BYTES, MAX_VERIFICATION_METHOD_ID_BYTES,
};

const MAX_EXPORTED_KEY_SET_JSON_BYTES: usize = 64 * 1_024 * 1_024;

#[path = "emit_empty_maps.rs"]
mod emit_empty_maps;

pub(super) fn to_json(exported: &ExportedKeySet) -> Result<Zeroizing<String>, crate::KeySetError> {
    let capacity = exported_json_capacity(exported)?;
    let mut writer = BoundedExportWriter::new(capacity);
    let mut proto = KeySetExport::default();
    for (id, key) in &exported.private {
        proto
            .private
            .insert(id.as_str().into(), key.as_str().into());
    }
    for (id, key) in &exported.public {
        proto.public.insert(id.as_str().into(), key.as_str().into());
    }
    let missing = [proto.private.is_empty(), proto.public.is_empty()]
        .into_iter()
        .filter(|empty| *empty)
        .count();
    let mut serializer = serde_json::Serializer::new(&mut writer);
    proto
        .serialize(emit_empty_maps::EmitEmptyMaps::new(
            &mut serializer,
            missing,
        ))
        .map_err(|_| crate::KeySetError::SerializationFailed)?;
    writer.into_string()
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

struct BoundedExportWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl BoundedExportWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(limit)),
            limit,
        }
    }

    fn into_string(mut self) -> Result<Zeroizing<String>, crate::KeySetError> {
        match String::from_utf8(core::mem::take(&mut *self.bytes)) {
            Ok(value) => Ok(Zeroizing::new(value)),
            Err(error) => {
                let mut bytes = error.into_bytes();
                bytes.zeroize();
                Err(crate::KeySetError::SerializationFailed)
            }
        }
    }
}

impl Write for BoundedExportWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let new_len = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| std::io::Error::other("key-set JSON limit exceeded"))?;
        if new_len > self.limit {
            return Err(std::io::Error::other("key-set JSON limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
