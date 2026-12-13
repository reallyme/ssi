// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use zeroize::Zeroize;

use crate::{
    entries::claim_value_from_path_entries_with_array_limit, parse_claim_path,
    validate::validate_value_resource_limits, ClaimMapping, ClaimPathEntry, ClaimValue,
    ClaimsError, ClaimsInvalidReason, MAX_CLAIMS_PER_REGISTRY, MAX_CLAIM_VALUE_DEPTH,
};

const MAX_PROJECTION_NODES: usize = 16_384;
const MAX_PROJECTION_BYTES: usize = 1_048_576;

const LIMIT_EXCEEDED: ClaimsError =
    ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded);

/// Copy selected values to canonical target paths, preserving each claim's type.
///
/// The source is borrowed. Targets are assembled under the same path rules as
/// [`crate::claim_value_from_path_entries`].
///
/// # Errors
///
/// Rejects invalid paths, missing source claims, conflicting target entries,
/// or resource-limit violations. Projection is limited to 512 selectors,
/// 16,384 value nodes, and 1 MiB of key and scalar buffer data.
pub fn map_claim_values(
    source: &ClaimValue,
    mappings: &[ClaimMapping],
) -> Result<ClaimValue, ClaimsError> {
    validate_projection(source, mappings.len())?;
    let mapped = assemble_mappings(source, mappings, Some(ProjectionBudget::new()))?;
    // The output includes newly created containers and array padding.
    validate_projection(&mapped, 0)?;
    Ok(mapped)
}

pub(super) fn map_claim_values_legacy(
    source: &ClaimValue,
    mappings: &[ClaimMapping],
) -> Result<ClaimValue, ClaimsError> {
    assemble_mappings(source, mappings, None)
}

fn assemble_mappings(
    source: &ClaimValue,
    mappings: &[ClaimMapping],
    mut copies: Option<ProjectionBudget>,
) -> Result<ClaimValue, ClaimsError> {
    let mut entries: Vec<ClaimPathEntry> = Vec::new();
    entries
        .try_reserve_exact(mappings.len())
        .map_err(|_| LIMIT_EXCEEDED)?;
    for mapping in mappings {
        let source_path = parse_claim_path(&mapping.source_path)?;
        let target_path = parse_claim_path(&mapping.target_path)?;
        let value = source
            .resolve_path(&source_path)?
            .ok_or(ClaimsError::UnknownClaim)?;
        if let Some(budget) = copies.as_mut() {
            if entries.iter().any(|entry| {
                entry.path.is_strict_ancestor_of(&target_path)
                    || target_path.is_strict_ancestor_of(&entry.path)
            }) {
                return Err(ClaimsError::InvalidInput(
                    ClaimsInvalidReason::ParentChildClaimPathConflict,
                ));
            }
            budget.charge_tree(value, target_path.segments().len())?;
        }
        entries.push(ClaimPathEntry {
            path: target_path,
            value: clone_claim_value(value)?,
        });
    }
    let array_slots = copies.map_or(usize::MAX, |_| MAX_PROJECTION_NODES);
    claim_value_from_path_entries_with_array_limit(entries, array_slots)
}

/// Copy a claim payload and replace selected values with typed nulls.
///
/// This preserves array positions and leaves other values and the input intact.
///
/// # Errors
///
/// Rejects invalid or unresolved paths and violations of the limits described
/// by [`map_claim_values`].
pub fn redact_claim_values(
    payload: &ClaimValue,
    redact_paths: &[String],
) -> Result<ClaimValue, ClaimsError> {
    validate_projection(payload, redact_paths.len())?;
    let mut output = clone_claim_value(payload)?;
    redact_claim_values_in_place(&mut output, redact_paths)?;
    Ok(output)
}

pub(super) fn redact_claim_values_in_place(
    output: &mut ClaimValue,
    redact_paths: &[String],
) -> Result<(), ClaimsError> {
    for path in redact_paths {
        let path = parse_claim_path(path)?;
        redact_claim_value(output, path.segments())?;
    }
    Ok(())
}

fn validate_projection(value: &ClaimValue, selectors: usize) -> Result<(), ClaimsError> {
    if selectors > MAX_CLAIMS_PER_REGISTRY {
        return Err(LIMIT_EXCEEDED);
    }
    ProjectionBudget::new().charge_tree(value, 0)?;
    validate_value_resource_limits(value, 0)
}

struct ProjectionBudget {
    nodes: usize,
    bytes: usize,
}

impl ProjectionBudget {
    const fn new() -> Self {
        Self {
            nodes: MAX_PROJECTION_NODES,
            bytes: MAX_PROJECTION_BYTES,
        }
    }

    fn charge_tree(&mut self, value: &ClaimValue, depth: usize) -> Result<(), ClaimsError> {
        if depth > MAX_CLAIM_VALUE_DEPTH {
            return Err(LIMIT_EXCEEDED);
        }
        self.nodes = self.nodes.checked_sub(1).ok_or(LIMIT_EXCEEDED)?;
        let next_depth = depth.checked_add(1).ok_or(LIMIT_EXCEEDED)?;
        let bytes = match value {
            ClaimValue::String(value) => value.len(),
            ClaimValue::Bytes(value) => value.len(),
            ClaimValue::Decimal(value) => value.as_str().len(),
            ClaimValue::Date(value) => value.as_str().len(),
            ClaimValue::DateTime(value) => value.as_str().len(),
            ClaimValue::Array(values) => {
                for value in values {
                    self.charge_tree(value, next_depth)?;
                }
                0
            }
            ClaimValue::Object(values) => {
                for (key, value) in values {
                    self.bytes = self.bytes.checked_sub(key.len()).ok_or(LIMIT_EXCEEDED)?;
                    self.charge_tree(value, next_depth)?;
                }
                0
            }
            ClaimValue::Null
            | ClaimValue::Boolean(_)
            | ClaimValue::Signed(_)
            | ClaimValue::Unsigned(_) => 0,
        };
        self.bytes = self.bytes.checked_sub(bytes).ok_or(LIMIT_EXCEEDED)?;
        Ok(())
    }
}

fn clone_claim_value(value: &ClaimValue) -> Result<ClaimValue, ClaimsError> {
    Ok(match value {
        ClaimValue::Null => ClaimValue::Null,
        ClaimValue::Boolean(value) => ClaimValue::Boolean(*value),
        ClaimValue::String(value) => ClaimValue::String(value.clone()),
        ClaimValue::Signed(value) => ClaimValue::Signed(*value),
        ClaimValue::Unsigned(value) => ClaimValue::Unsigned(*value),
        ClaimValue::Decimal(value) => {
            ClaimValue::Decimal(crate::ClaimDecimal::new(value.as_str().to_owned())?)
        }
        ClaimValue::Bytes(value) => ClaimValue::Bytes(value.clone()),
        ClaimValue::Date(value) => {
            ClaimValue::Date(crate::ClaimDate::new(value.as_str().to_owned())?)
        }
        ClaimValue::DateTime(value) => {
            ClaimValue::DateTime(crate::ClaimDateTime::new(value.as_str().to_owned())?)
        }
        ClaimValue::Array(values) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(clone_claim_value(value)?);
            }
            ClaimValue::Array(out)
        }
        ClaimValue::Object(values) => {
            let mut out = BTreeMap::new();
            for (key, value) in values {
                let value = match clone_claim_value(value) {
                    Ok(value) => value,
                    Err(error) => {
                        drop(ClaimValue::Object(out));
                        return Err(error);
                    }
                };
                out.insert(key.clone(), value);
            }
            ClaimValue::Object(out)
        }
    })
}

fn redact_claim_value(
    value: &mut ClaimValue,
    path: &[crate::ClaimPathSegment],
) -> Result<(), ClaimsError> {
    let Some((first, rest)) = path.split_first() else {
        value.zeroize();
        *value = ClaimValue::Null;
        return Ok(());
    };

    match (value, first) {
        (ClaimValue::Object(object), crate::ClaimPathSegment::Field(field)) => {
            let target = object.get_mut(field).ok_or(ClaimsError::UnknownClaim)?;
            redact_claim_value(target, rest)
        }
        (ClaimValue::Array(array), crate::ClaimPathSegment::ArrayIndex(index)) => {
            let index = usize::try_from(*index).map_err(|_| {
                ClaimsError::InvalidInput(crate::ClaimsInvalidReason::InvalidClaimPathSegment)
            })?;
            let target = array.get_mut(index).ok_or(ClaimsError::UnknownClaim)?;
            redact_claim_value(target, rest)
        }
        _ => Err(ClaimsError::InvalidInput(
            crate::ClaimsInvalidReason::InvalidClaimPath,
        )),
    }
}
