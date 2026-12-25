// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/resolve_claim_path_operations_api.rs");

fn resolve_claim_path_impl<'a>(
    value: &'a ClaimValue,
    path: &ClaimPath,
) -> Result<Option<&'a ClaimValue>, ClaimsError> {
    let mut current = value;
    for segment in path.segments() {
        let next = select_path_claim(
            segment,
            |field| match current {
                ClaimValue::Object(values) => values.get(field),
                _ => None,
            },
            |index| match current {
                ClaimValue::Array(values) => {
                    let index = usize::try_from(index).map_err(|_| {
                        ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidClaimPathSegment)
                    })?;
                    Ok(values.get(index))
                }
                _ => Ok(None),
            },
        )?;
        let Some(next) = next else {
            return Ok(None);
        };
        current = next;
    }
    Ok(Some(current))
}

pub(crate) fn select_path_claim<T>(
    segment: &ClaimPathSegment,
    field: impl FnOnce(&str) -> Option<T>,
    index: impl FnOnce(u32) -> Result<Option<T>, ClaimsError>,
) -> Result<Option<T>, ClaimsError> {
    match segment {
        ClaimPathSegment::Field(name) => Ok(field(name)),
        ClaimPathSegment::ArrayIndex(position) => index(*position),
    }
}
