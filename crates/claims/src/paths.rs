// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimsError, ClaimsInvalidReason};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const CLAIM_PATH_ROOT: &str = "/claims";
const CLAIM_PATH_PREFIX: &str = "/claims/";
// Numeric JSON object member names occur in external credential profiles such
// as ARF PID `age_equal_or_over`. They must not be parsed as array selectors,
// so canonical claim paths reserve `~2` for numeric field segments.
const NUMERIC_FIELD_ESCAPE: &str = "~2";

include!("generated/paths_symbols_api.rs");

include!("generated/paths_models_api.rs");

impl core::fmt::Debug for ClaimPath {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ClaimPath([REDACTED])")
    }
}

impl core::fmt::Debug for ClaimPathSegment {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ClaimPathSegment([REDACTED])")
    }
}

include!("generated/paths_methods_api.rs");

impl ClaimPath {
    fn parse_impl(path: &str) -> Result<Self, ClaimsError> {
        parse_claim_path(path)
    }

    fn claim_id_impl(&self) -> Option<String> {
        if self.segments.is_empty() {
            return None;
        }
        self.canonical_id().ok()
    }

    fn canonical_id(&self) -> Result<String, ClaimsError> {
        use core::fmt::Write;
        let mut out = Zeroizing::new(String::new());
        // A parsed path already passed the total byte limit. Reserve once so
        // appending a segment never retires an unwiped prefix.
        out.try_reserve_exact(MAX_CLAIM_PATH_BYTES)
            .map_err(|_| path_limit())?;
        for segment in &self.segments {
            if !out.is_empty() {
                out.push('/');
            }
            match segment {
                ClaimPathSegment::Field(field) => {
                    let encoded = Zeroizing::new(escape_field_segment(field)?);
                    out.push_str(&encoded);
                }
                ClaimPathSegment::ArrayIndex(index) => {
                    write!(out, "{index}").map_err(|_| path_limit())?;
                }
            }
        }
        Ok(core::mem::take(&mut *out))
    }

    fn segments_impl(&self) -> &[ClaimPathSegment] {
        &self.segments
    }

    fn is_strict_ancestor_of_impl(&self, other: &Self) -> bool {
        self.segments.len() < other.segments.len()
            && other.segments.starts_with(self.segments.as_slice())
    }

    /// Return the canonical claim identifiers of every strict, non-root ancestor.
    ///
    /// Canonical segment rendering is injective, so identifier equality is
    /// equivalent to segment-wise equality used by [`Self::is_strict_ancestor_of`].
    pub(crate) fn strict_ancestor_claim_ids(&self) -> Result<Vec<String>, ClaimsError> {
        let mut out = Vec::new();
        let Some(count) = self.segments.len().checked_sub(1) else {
            return Ok(out);
        };
        if count == 0 {
            return Ok(out);
        }
        out.try_reserve_exact(count).map_err(|_| path_limit())?;
        let canonical = Zeroizing::new(self.canonical_id()?);
        // Literal slashes within field names are encoded as ~1.
        for (end, _) in canonical.match_indices('/') {
            let prefix = canonical.get(..end).ok_or_else(path_limit)?;
            let mut ancestor = String::new();
            ancestor.try_reserve_exact(end).map_err(|_| path_limit())?;
            ancestor.push_str(prefix);
            out.push(ancestor);
        }
        Ok(out)
    }
}

const fn path_limit() -> ClaimsError {
    ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimPathTooLong)
}

include!("generated/paths_operations_api.rs");

fn claim_path_impl(claim_id: &str) -> Option<String> {
    if !is_valid_claim_id(claim_id) {
        return None;
    }
    let capacity = CLAIM_PATH_PREFIX.len().checked_add(claim_id.len())?;
    let mut out = String::new();
    out.try_reserve_exact(capacity).ok()?;
    out.push_str(CLAIM_PATH_PREFIX);
    out.push_str(claim_id);
    Some(out)
}

fn claim_id_from_path_impl(path: &str) -> Option<&str> {
    let claim_id = path.strip_prefix(CLAIM_PATH_PREFIX)?;
    if parse_claim_path(path).is_ok() {
        Some(claim_id)
    } else {
        None
    }
}

fn is_valid_claim_id_impl(claim_id: &str) -> bool {
    if claim_id.trim().is_empty() {
        return false;
    }
    let Some(path_len) = CLAIM_PATH_PREFIX.len().checked_add(claim_id.len()) else {
        return false;
    };
    if path_len > MAX_CLAIM_PATH_BYTES {
        return false;
    }
    let mut path = Zeroizing::new(String::new());
    if path.try_reserve_exact(path_len).is_err() {
        return false;
    }
    path.push_str(CLAIM_PATH_PREFIX);
    path.push_str(claim_id);
    parse_claim_path(path.as_str()).is_ok()
}

fn parse_claim_path_impl(path: &str) -> Result<ClaimPath, ClaimsError> {
    if path.len() > MAX_CLAIM_PATH_BYTES {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimPathTooLong,
        ));
    }
    if path == CLAIM_PATH_ROOT {
        return Ok(ClaimPath {
            segments: Vec::new(),
        });
    }
    let remainder = path
        .strip_prefix(CLAIM_PATH_PREFIX)
        .ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPath,
        ))?;
    if remainder.is_empty() || remainder.ends_with('/') {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPath,
        ));
    }

    let raw_segments = remainder.split('/');
    let depth = raw_segments.clone().count();
    if depth > MAX_CLAIM_PATH_DEPTH {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimPathTooDeep,
        ));
    }

    let mut path = ClaimPath {
        segments: Vec::new(),
    };
    path.segments
        .try_reserve_exact(depth)
        .map_err(|_| path_limit())?;
    for raw in raw_segments {
        if raw.is_empty() {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidClaimPath,
            ));
        }
        path.segments.push(parse_segment(raw)?);
    }
    if matches!(path.segments.first(), Some(ClaimPathSegment::ArrayIndex(_))) {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPathSegment,
        ));
    }

    Ok(path)
}

fn parse_segment(raw: &str) -> Result<ClaimPathSegment, ClaimsError> {
    reject_wildcard(raw)?;
    if is_decimal_index(raw) {
        let index = parse_array_index(raw)?;
        return Ok(ClaimPathSegment::ArrayIndex(index));
    }
    let (mut field, numeric_field_escape) = decode_field_segment(raw)?;
    validate_field_segment(field.as_str(), numeric_field_escape)?;
    Ok(ClaimPathSegment::Field(core::mem::take(&mut *field)))
}

fn reject_wildcard(raw: &str) -> Result<(), ClaimsError> {
    if raw == "*" {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::WildcardClaimPathNotAllowed,
        ));
    }
    Ok(())
}

fn parse_array_index(raw: &str) -> Result<u32, ClaimsError> {
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPathSegment,
        ));
    }
    raw.parse::<u32>()
        .map_err(|_| ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidClaimPathSegment))
}

fn is_decimal_index(raw: &str) -> bool {
    raw.bytes().all(|byte| byte.is_ascii_digit())
}

fn decode_field_segment(raw: &str) -> Result<(Zeroizing<String>, bool), ClaimsError> {
    let mut out = Zeroizing::new(String::new());
    out.try_reserve_exact(raw.len()).map_err(|_| path_limit())?;
    if let Some(numeric_field) = raw.strip_prefix(NUMERIC_FIELD_ESCAPE) {
        if numeric_field.is_empty() || !is_decimal_index(numeric_field) {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidClaimPathSegment,
            ));
        }
        out.push_str(numeric_field);
        return Ok((out, true));
    }

    let mut characters = raw.chars();
    while let Some(character) = characters.next() {
        if character != '~' {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            Some(_) | None => {
                return Err(ClaimsError::InvalidInput(
                    ClaimsInvalidReason::InvalidClaimPathSegment,
                ));
            }
        }
    }
    Ok((out, false))
}

fn validate_field_segment(field: &str, numeric_field_escape: bool) -> Result<(), ClaimsError> {
    if field.is_empty()
        || field.len() > MAX_CLAIM_PATH_SEGMENT_BYTES
        || field == "."
        || field == ".."
        || field == "*"
        || field.bytes().any(|byte| byte.is_ascii_control())
        || (!numeric_field_escape && field.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPathSegment,
        ));
    }
    Ok(())
}

fn escape_field_segment_impl(field: &str) -> Result<String, ClaimsError> {
    validate_field_segment(field, true)?;
    let numeric = !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit());
    let extra = if numeric {
        NUMERIC_FIELD_ESCAPE.len()
    } else {
        field
            .bytes()
            .filter(|byte| matches!(byte, b'~' | b'/'))
            .count()
    };
    let capacity = field.len().checked_add(extra).ok_or_else(path_limit)?;
    // Reserve before writing identifying field names so escaping does not
    // release an earlier allocation containing a partially encoded name.
    let mut out = String::new();
    out.try_reserve_exact(capacity).map_err(|_| path_limit())?;
    if numeric {
        out.push_str(NUMERIC_FIELD_ESCAPE);
        out.push_str(field);
        return Ok(out);
    }

    for character in field.chars() {
        match character {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            value => out.push(value),
        }
    }
    Ok(out)
}

#[cfg(kani)]
#[path = "paths/proof_tests.rs"]
mod proof_tests;
