// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ClaimPath, ClaimPathSegment, ClaimValue, ClaimsError, ClaimsInvalidReason,
    MAX_CLAIM_ARRAY_ITEMS, MAX_CLAIM_OBJECT_PROPERTIES,
};
use std::collections::{BTreeMap, BTreeSet};

/// One normalized claim value addressed by canonical claim path.
///
/// This is the preferred internal adapter shape for protobuf/Buffa transports:
/// generated models can map typed value oneofs into `ClaimValue` and carry the
/// canonical `/claims/...` selector separately, without first inventing a JSON
/// object representation.
#[derive(Debug, Eq, PartialEq)]
pub struct ClaimPathEntry {
    /// Canonical path identifying the claim value.
    pub path: ClaimPath,

    /// Normalized value at the path.
    pub value: ClaimValue,
}

/// Build a normalized root object from canonical path entries.
pub fn claim_value_from_path_entries<I>(entries: I) -> Result<ClaimValue, ClaimsError>
where
    I: IntoIterator<Item = ClaimPathEntry>,
{
    claim_value_from_path_entries_with_array_limit(entries, usize::MAX)
}

pub(crate) fn claim_value_from_path_entries_with_array_limit<I>(
    entries: I,
    mut remaining_array_slots: usize,
) -> Result<ClaimValue, ClaimsError>
where
    I: IntoIterator<Item = ClaimPathEntry>,
{
    let mut root = ClaimValue::Object(BTreeMap::new());
    let mut observed_paths = BTreeSet::new();
    for entry in entries {
        let claim_id = entry.path.claim_id().ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPath,
        ))?;
        if !observed_paths.insert(claim_id) {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::DuplicateClaimPath,
            ));
        }
        insert_entry(
            &mut root,
            entry.path.segments(),
            entry.value,
            &mut remaining_array_slots,
        )?;
    }
    Ok(root)
}

fn insert_entry(
    current: &mut ClaimValue,
    segments: &[ClaimPathSegment],
    value: ClaimValue,
    remaining_array_slots: &mut usize,
) -> Result<(), ClaimsError> {
    let Some((first, rest)) = segments.split_first() else {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPath,
        ));
    };

    match first {
        ClaimPathSegment::Field(field) => {
            insert_field(current, field.as_str(), rest, value, remaining_array_slots)
        }
        ClaimPathSegment::ArrayIndex(index) => {
            insert_array_index(current, *index, rest, value, remaining_array_slots)
        }
    }
}

fn insert_field(
    current: &mut ClaimValue,
    field: &str,
    rest: &[ClaimPathSegment],
    value: ClaimValue,
    remaining_array_slots: &mut usize,
) -> Result<(), ClaimsError> {
    if !field.is_ascii() {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ConfusableClaimName,
        ));
    }
    let ClaimValue::Object(object) = current else {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ParentChildClaimPathConflict,
        ));
    };
    if rest.is_empty() {
        if object.insert(field.to_owned(), value).is_some() {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::DuplicateClaimPath,
            ));
        }
        return Ok(());
    }

    if object.len() >= MAX_CLAIM_OBJECT_PROPERTIES && !object.contains_key(field) {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimValueLimitExceeded,
        ));
    }
    let next_segment = rest.first().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidClaimPath,
    ))?;
    let next = object
        .entry(field.to_owned())
        .or_insert_with(|| container_for_next(next_segment));
    insert_entry(next, rest, value, remaining_array_slots)
}

fn insert_array_index(
    current: &mut ClaimValue,
    index: u32,
    rest: &[ClaimPathSegment],
    value: ClaimValue,
    remaining_array_slots: &mut usize,
) -> Result<(), ClaimsError> {
    let ClaimValue::Array(array) = current else {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ParentChildClaimPathConflict,
        ));
    };
    let index = usize::try_from(index)
        .map_err(|_| ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidClaimPathSegment))?;
    if index >= MAX_CLAIM_ARRAY_ITEMS {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimValueLimitExceeded,
        ));
    }
    if array.len() <= index {
        let limit = ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded);
        let target_len = index.checked_add(1).ok_or(limit)?;
        let added_slots = target_len.checked_sub(array.len()).ok_or(limit)?;
        *remaining_array_slots = remaining_array_slots
            .checked_sub(added_slots)
            .ok_or(limit)?;
        array.resize_with(target_len, || ClaimValue::Null);
    }
    let slot = array.get_mut(index).ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidClaimPathSegment,
    ))?;
    if rest.is_empty() {
        if !matches!(slot, ClaimValue::Null) {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::DuplicateClaimPath,
            ));
        }
        *slot = value;
        return Ok(());
    }

    if matches!(slot, ClaimValue::Null) {
        let next_segment = rest.first().ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPath,
        ))?;
        *slot = container_for_next(next_segment);
    }
    insert_entry(slot, rest, value, remaining_array_slots)
}

fn container_for_next(segment: &ClaimPathSegment) -> ClaimValue {
    match segment {
        ClaimPathSegment::Field(_) => ClaimValue::Object(BTreeMap::new()),
        ClaimPathSegment::ArrayIndex(_) => ClaimValue::Array(Vec::new()),
    }
}
