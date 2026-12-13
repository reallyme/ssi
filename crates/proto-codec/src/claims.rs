// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use reallyme_credential_claims::{
    claim_path, escape_field_segment, parse_claim_path, validate_date, validate_date_time,
    validate_decimal, MAX_CLAIM_ARRAY_ITEMS, MAX_CLAIM_BYTES_VALUE_BYTES,
    MAX_CLAIM_OBJECT_PROPERTIES, MAX_CLAIM_OPENINGS_PER_BUNDLE, MAX_CLAIM_PATH_SEGMENT_BYTES,
    MAX_CLAIM_STRING_BYTES, MAX_CLAIM_VALUE_DEPTH,
};
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::{
    __buffa::view::oneof::claim_value::Kind as ViewKind, claim_value::Kind as OwnedKind,
    AuthenticatedClaim, AuthenticatedClaimMap, AuthenticatedClaimMapView, AuthenticatedClaimView,
    ClaimValue, ClaimValueMember, ClaimValueMemberView, ClaimValueView,
};
use reallyme_ssi_proto::GuardedJsonString;
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_CLAIM_MAP_BUDGET: usize = 1_048_576;

/// Stable failure classes for a transported claim map.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum AuthenticatedClaimMapErrorReason {
    /// The projection did not carry any claims.
    #[error("claim map is empty")]
    EmptyMap,
    /// A path was malformed or repeated.
    #[error("claim path is invalid")]
    InvalidPath,
    /// A value or its selected oneof arm was absent.
    #[error("claim value is absent")]
    MissingValue,
    /// A typed scalar or object member is invalid.
    #[error("claim value is invalid")]
    InvalidValue,
    /// The map exceeded an aggregate or structural resource limit.
    #[error("claim map exceeded a resource limit")]
    ResourceLimit,
}

/// Deterministic validation error without claim material.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error(transparent)]
pub struct AuthenticatedClaimMapError(#[from] pub AuthenticatedClaimMapErrorReason);

/// Build the canonical claim-map path for one raw top-level object field.
///
/// A numeric field name stays an object key. A slash in the name stays within
/// the same field segment. The result can be moved into `AuthenticatedClaim`.
pub fn top_level_claim_path(field: &str) -> Result<GuardedJsonString, AuthenticatedClaimMapError> {
    if field.len() > MAX_CLAIM_PATH_SEGMENT_BYTES {
        return Err(AuthenticatedClaimMapErrorReason::InvalidPath.into());
    }
    let escaped = Zeroizing::new(escape_field_segment(field));
    let path = claim_path(escaped.as_str()).ok_or(AuthenticatedClaimMapErrorReason::InvalidPath)?;
    Ok(GuardedJsonString::from(path))
}

/// Validate the shape and bounds of a transported claim map without owning its values.
///
/// A successful check does not authenticate the executor or bind its response
/// to an issuance request. Callers retain those obligations and must bound the
/// raw response before decoding a view.
pub fn validate_authenticated_claim_map_view(
    map: &AuthenticatedClaimMapView<'_>,
) -> Result<(), AuthenticatedClaimMapError> {
    validate_entries(&map.claims)
}

/// Validate an owned transported claim map by borrowing its existing storage.
///
/// The same shape and resource rules apply as for a decoded view. Successful
/// validation says nothing about which verifier supplied the map.
pub fn validate_authenticated_claim_map(
    map: &AuthenticatedClaimMap,
) -> Result<(), AuthenticatedClaimMapError> {
    validate_entries(&map.claims)
}

trait ClaimEntry {
    type Value: ClaimValueRef;
    fn key(&self) -> &str;
    fn value(&self) -> Option<&Self::Value>;
}

trait ClaimValueRef: Sized {
    type Member: ClaimEntry<Value = Self>;
    fn kind(&self) -> Option<BorrowedKind<'_, Self>>;
}

enum BorrowedKind<'a, V: ClaimValueRef> {
    Scalar,
    Text(&'a str),
    Decimal(&'a str),
    Bytes(&'a [u8]),
    Date(&'a str),
    DateTime(&'a str),
    Array(&'a [V]),
    Object(&'a [V::Member]),
}

impl ClaimEntry for AuthenticatedClaim {
    type Value = ClaimValue;
    fn key(&self) -> &str {
        self.claim_path.as_str()
    }
    fn value(&self) -> Option<&Self::Value> {
        self.value.as_option()
    }
}

impl ClaimEntry for ClaimValueMember {
    type Value = ClaimValue;
    fn key(&self) -> &str {
        self.name.as_str()
    }
    fn value(&self) -> Option<&Self::Value> {
        self.value.as_option()
    }
}

impl<'wire> ClaimEntry for AuthenticatedClaimView<'wire> {
    type Value = ClaimValueView<'wire>;
    fn key(&self) -> &str {
        self.claim_path
    }
    fn value(&self) -> Option<&Self::Value> {
        self.value.as_option()
    }
}

impl<'wire> ClaimEntry for ClaimValueMemberView<'wire> {
    type Value = ClaimValueView<'wire>;
    fn key(&self) -> &str {
        self.name
    }
    fn value(&self) -> Option<&Self::Value> {
        self.value.as_option()
    }
}

impl ClaimValueRef for ClaimValue {
    type Member = ClaimValueMember;
    fn kind(&self) -> Option<BorrowedKind<'_, Self>> {
        Some(match self.kind.as_ref()? {
            OwnedKind::NullValue(_)
            | OwnedKind::BooleanValue(_)
            | OwnedKind::SignedValue(_)
            | OwnedKind::UnsignedValue(_) => BorrowedKind::Scalar,
            OwnedKind::StringValue(value) => BorrowedKind::Text(value),
            OwnedKind::DecimalValue(value) => BorrowedKind::Decimal(value),
            OwnedKind::BytesValue(value) => BorrowedKind::Bytes(value),
            OwnedKind::DateValue(value) => BorrowedKind::Date(value),
            OwnedKind::DateTimeValue(value) => BorrowedKind::DateTime(value),
            OwnedKind::ArrayValue(value) => BorrowedKind::Array(&value.values),
            OwnedKind::ObjectValue(value) => BorrowedKind::Object(&value.members),
        })
    }
}

impl<'wire> ClaimValueRef for ClaimValueView<'wire> {
    type Member = ClaimValueMemberView<'wire>;
    fn kind(&self) -> Option<BorrowedKind<'_, Self>> {
        Some(match self.kind.as_ref()? {
            ViewKind::NullValue(_)
            | ViewKind::BooleanValue(_)
            | ViewKind::SignedValue(_)
            | ViewKind::UnsignedValue(_) => BorrowedKind::Scalar,
            ViewKind::StringValue(value) => BorrowedKind::Text(value),
            ViewKind::DecimalValue(value) => BorrowedKind::Decimal(value),
            ViewKind::BytesValue(value) => BorrowedKind::Bytes(value),
            ViewKind::DateValue(value) => BorrowedKind::Date(value),
            ViewKind::DateTimeValue(value) => BorrowedKind::DateTime(value),
            ViewKind::ArrayValue(value) => BorrowedKind::Array(&value.values),
            ViewKind::ObjectValue(value) => BorrowedKind::Object(&value.members),
        })
    }
}

fn validate_entries(claims: &[impl ClaimEntry]) -> Result<(), AuthenticatedClaimMapError> {
    use AuthenticatedClaimMapErrorReason as Reason;
    if claims.is_empty() {
        return Err(Reason::EmptyMap.into());
    }
    if claims.len() > MAX_CLAIM_OPENINGS_PER_BUNDLE {
        return Err(Reason::ResourceLimit.into());
    }
    let mut paths = BTreeSet::new();
    let mut budget = MAX_CLAIM_MAP_BUDGET;
    for claim in claims {
        charge(&mut budget, claim.key().len())?;
        parse_claim_path(claim.key()).map_err(|_| Reason::InvalidPath)?;
        if !paths.insert(claim.key()) {
            return Err(Reason::InvalidPath.into());
        }
        validate_value(claim.value().ok_or(Reason::MissingValue)?, 0, &mut budget)?;
    }
    Ok(())
}

fn validate_value(
    value: &impl ClaimValueRef,
    depth: usize,
    budget: &mut usize,
) -> Result<(), AuthenticatedClaimMapError> {
    use AuthenticatedClaimMapErrorReason as Reason;
    if depth > MAX_CLAIM_VALUE_DEPTH {
        return Err(Reason::ResourceLimit.into());
    }
    charge(budget, 1)?;
    let next_depth = depth.checked_add(1).ok_or(Reason::ResourceLimit)?;
    match value.kind().ok_or(Reason::MissingValue)? {
        BorrowedKind::Scalar => {}
        BorrowedKind::Text(text) => validate_text(text, budget)?,
        BorrowedKind::Decimal(text) => {
            validate_text(text, budget)?;
            validate_decimal(text).map_err(|_| Reason::InvalidValue)?;
        }
        BorrowedKind::Bytes(bytes) => {
            if bytes.len() > MAX_CLAIM_BYTES_VALUE_BYTES {
                return Err(Reason::ResourceLimit.into());
            }
            charge(budget, bytes.len())?;
        }
        BorrowedKind::Date(text) => {
            validate_text(text, budget)?;
            validate_date(text).map_err(|_| Reason::InvalidValue)?;
        }
        BorrowedKind::DateTime(text) => {
            validate_text(text, budget)?;
            validate_date_time(text).map_err(|_| Reason::InvalidValue)?;
        }
        BorrowedKind::Array(array) => {
            if array.len() > MAX_CLAIM_ARRAY_ITEMS {
                return Err(Reason::ResourceLimit.into());
            }
            for child in array {
                validate_value(child, next_depth, budget)?;
            }
        }
        BorrowedKind::Object(object) => {
            if object.len() > MAX_CLAIM_OBJECT_PROPERTIES {
                return Err(Reason::ResourceLimit.into());
            }
            let mut names = BTreeSet::new();
            for member in object {
                validate_text(member.key(), budget)?;
                if !names.insert(member.key()) {
                    return Err(Reason::InvalidValue.into());
                }
                validate_value(
                    member.value().ok_or(Reason::MissingValue)?,
                    next_depth,
                    budget,
                )?;
            }
        }
    }
    Ok(())
}

fn validate_text(text: &str, budget: &mut usize) -> Result<(), AuthenticatedClaimMapError> {
    if text.len() > MAX_CLAIM_STRING_BYTES {
        return Err(AuthenticatedClaimMapErrorReason::ResourceLimit.into());
    }
    charge(budget, text.len())
}

fn charge(budget: &mut usize, amount: usize) -> Result<(), AuthenticatedClaimMapError> {
    *budget = budget
        .checked_sub(amount)
        .ok_or(AuthenticatedClaimMapErrorReason::ResourceLimit)?;
    Ok(())
}
