// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

use super::ValuePosition;
use crate::disclose::{validate_object_claim_name, DisclosureKind, ARRAY_DIGEST_CLAIM_NAME};
use crate::registered_claims::is_non_selectively_disclosable_claim;
use crate::SdJwtEnvelopeError;

#[cfg(kani)]
mod proof_tests;

// A placeholder occupies an entire array slot. An ordinary object with a
// stray `...` member is rejected separately when its members are validated.
pub(super) fn select_array_placeholder(
    position: ValuePosition,
    sole_member: bool,
    member: Option<&LegacyJsonValue>,
) -> Result<Option<&str>, SdJwtEnvelopeError> {
    let (true, Some(member)) = (sole_member, member) else {
        return Ok(None);
    };
    if position != ValuePosition::ArrayElement {
        return Err(SdJwtEnvelopeError::InvalidReservedClaimPlacement);
    }
    member
        .as_str()
        .map(Some)
        .ok_or(SdJwtEnvelopeError::InvalidDigestPlaceholder)
}

pub(super) fn validate_hash_claim_placement(
    position: ValuePosition,
    present: bool,
) -> Result<(), SdJwtEnvelopeError> {
    if present && position != ValuePosition::Root {
        return Err(SdJwtEnvelopeError::InvalidReservedClaimPlacement);
    }
    Ok(())
}

pub(super) fn validate_object_member_placement(name: &str) -> Result<(), SdJwtEnvelopeError> {
    if name == ARRAY_DIGEST_CLAIM_NAME {
        return Err(SdJwtEnvelopeError::InvalidReservedClaimPlacement);
    }
    Ok(())
}

pub(super) fn select_disclosed_object_claim(
    disclosure: Option<&DisclosureKind>,
    at_root: bool,
    contains: impl FnOnce(&str) -> bool,
) -> Result<Option<(&str, &LegacyJsonValue)>, SdJwtEnvelopeError> {
    match disclosure {
        Some(DisclosureKind::ObjectProperty {
            claim_name,
            claim_value,
        }) => {
            validate_object_claim_name(claim_name)?;
            if at_root && is_non_selectively_disclosable_claim(claim_name) {
                return Err(SdJwtEnvelopeError::NonSelectivelyDisclosableClaim);
            }
            if contains(claim_name) {
                return Err(SdJwtEnvelopeError::ConflictingDisclosureClaim);
            }
            Ok(Some((claim_name, claim_value)))
        }
        // A commitment in an object's `_sd` list can reveal only a property.
        Some(DisclosureKind::ArrayElement { .. }) => {
            Err(SdJwtEnvelopeError::InvalidDisclosureFormat)
        }
        None => Ok(None),
    }
}

pub(super) fn select_disclosed_array_value(
    disclosure: Option<&DisclosureKind>,
) -> Result<Option<&LegacyJsonValue>, SdJwtEnvelopeError> {
    match disclosure {
        Some(DisclosureKind::ArrayElement { claim_value }) => Ok(Some(claim_value)),
        Some(DisclosureKind::ObjectProperty { .. }) => {
            Err(SdJwtEnvelopeError::InvalidDisclosureFormat)
        }
        None => Ok(None),
    }
}
