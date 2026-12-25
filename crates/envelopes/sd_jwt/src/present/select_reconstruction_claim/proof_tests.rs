// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;
use core::ptr;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonValue,
};

use super::{
    select_array_placeholder, select_disclosed_array_value, select_disclosed_object_claim,
    validate_hash_claim_placement, validate_object_member_placement, SdJwtEnvelopeError,
    ValuePosition,
};
use crate::DisclosureKind;

use super::super::resolve_disclosure_dependencies;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MixedCommitment {
    Group,
    ArrayItem,
    Leaf,
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn mixed_disclosures_select_a_leaf_only_through_both_authenticated_ancestors() {
    use MixedCommitment::{ArrayItem, Group, Leaf};

    let group_supplied: bool = kani::any();
    let item_supplied: bool = kani::any();
    let leaf_supplied: bool = kani::any();
    let reversed: bool = kani::any();
    // Keep digest lookup finite. The separate selector proofs establish
    // that each matched node supplies its JSON value of the correct kind.
    let mut pending = [
        group_supplied.then_some(Group),
        item_supplied.then_some(ArrayItem),
        leaf_supplied.then_some(Leaf),
    ];
    if reversed {
        pending.reverse();
    }
    let mut group_matched = false;
    let mut item_matched = false;
    let mut leaf_matched = false;
    let result = resolve_disclosure_dependencies(&mut pending, |entry| {
        match entry {
            Group => group_matched = true,
            ArrayItem if group_matched => item_matched = true,
            Leaf if item_matched => leaf_matched = true,
            ArrayItem | Leaf => return Ok(Some(entry)),
        }
        Ok(None)
    });

    let expected = match (group_supplied, item_supplied, leaf_supplied) {
        (_, false, false) | (true, true, _) => Ok(()),
        _ => Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    };
    assert_eq!(result, expected);
    assert_eq!(group_matched, group_supplied);
    assert_eq!(item_matched, group_supplied && item_supplied);
    assert_eq!(
        leaf_matched,
        group_supplied && item_supplied && leaf_supplied
    );
    kani::cover!(reversed && leaf_matched && result.is_ok());
    kani::cover!(group_supplied && !item_supplied && leaf_supplied && result.is_err());
    kani::cover!(!group_supplied && item_supplied && leaf_supplied && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn structural_metadata_is_limited_to_its_issuer_tree_position() {
    let position: ValuePosition = kani::any();
    let sole_member: bool = kani::any();
    let has_placeholder: bool = kani::any();
    let digest_is_text: bool = kani::any();
    let has_hash_algorithm: bool = kani::any();
    let member = ManuallyDrop::new(if digest_is_text {
        LegacyJsonValue::from("d".to_owned())
    } else {
        LegacyJsonValue::default().with_kind(Kind::BooleanValue(kani::any()))
    });
    let selected =
        select_array_placeholder(position, sole_member, has_placeholder.then_some(&*member));
    let result = match selected {
        Ok(Some(digest)) => Ok(Some(digest)),
        Ok(None) => validate_hash_claim_placement(position, has_hash_algorithm).and_then(|()| {
            let name = if has_placeholder { "..." } else { "ordinary" };
            validate_object_member_placement(name).map(|()| None)
        }),
        Err(error) => Err(error),
    };

    let placement_error = SdJwtEnvelopeError::InvalidReservedClaimPlacement;
    let expected = if has_placeholder {
        if !sole_member || position != ValuePosition::ArrayElement {
            Err(placement_error)
        } else if !digest_is_text {
            Err(SdJwtEnvelopeError::InvalidDigestPlaceholder)
        } else {
            Ok(Some("d"))
        }
    } else if has_hash_algorithm && position != ValuePosition::Root {
        Err(placement_error)
    } else {
        Ok(None)
    };
    assert_eq!(result, expected);
    kani::cover!(
        has_hash_algorithm && !has_placeholder && position == ValuePosition::Root && result.is_ok()
    );
    kani::cover!(
        has_hash_algorithm
            && !has_placeholder
            && position == ValuePosition::Nested
            && result == Err(placement_error)
    );
    kani::cover!(
        has_placeholder
            && !sole_member
            && position == ValuePosition::ArrayElement
            && result == Err(placement_error)
    );
    kani::cover!(result == Ok(Some("d")));
    kani::cover!(result == Err(SdJwtEnvelopeError::InvalidDigestPlaceholder));
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(16)]
fn object_reconstruction_preserves_members_and_protects_registered_root_claims() {
    let at_root: bool = kani::any();
    let present: bool = kani::any();
    let occupied: bool = kani::any();
    let registered: bool = kani::any();
    let regular = ManuallyDrop::new(DisclosureKind::ObjectProperty {
        claim_name: "a".to_owned(),
        claim_value: LegacyJsonValue::default().with_kind(Kind::BooleanValue(kani::any())),
    });
    let confirmation = ManuallyDrop::new(DisclosureKind::ObjectProperty {
        claim_name: "cnf".to_owned(),
        claim_value: LegacyJsonValue::default().with_kind(Kind::BooleanValue(kani::any())),
    });
    let disclosure = if registered {
        &*confirmation
    } else {
        &*regular
    };
    let DisclosureKind::ObjectProperty {
        claim_name,
        claim_value,
    } = disclosure
    else {
        assert!(false, "the fixture is an object disclosure");
        return;
    };
    let mut checked_name = false;
    let result = select_disclosed_object_claim(present.then_some(disclosure), at_root, |actual| {
        assert!(ptr::eq(actual, claim_name.as_str()));
        checked_name = true;
        occupied
    });
    let forbidden = at_root && registered;
    assert_eq!(checked_name, present && !forbidden);
    match result {
        Ok(None) => {
            assert!(!present);
        }
        Err(SdJwtEnvelopeError::NonSelectivelyDisclosableClaim) => {
            assert!(present && forbidden);
        }
        Err(SdJwtEnvelopeError::ConflictingDisclosureClaim) => {
            assert!(present && !forbidden && occupied);
        }
        Ok(Some((selected_name, value))) => {
            assert!(present && !forbidden && !occupied);
            assert!(ptr::eq(selected_name, claim_name.as_str()));
            assert!(ptr::eq(value, claim_value));
        }
        Err(_) => {
            assert!(false, "valid fixture names have no other rejection path");
        }
    }
    kani::cover!(registered && !at_root && matches!(result, Ok(Some(_))));
    kani::cover!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                SdJwtEnvelopeError::NonSelectivelyDisclosableClaim
            )))
    );
    kani::cover!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                SdJwtEnvelopeError::ConflictingDisclosureClaim
            )))
    );
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(4)]
fn only_a_matching_disclosure_kind_can_supply_a_reconstructed_value() {
    let supplied: bool = kani::any();
    let array_disclosure: bool = kani::any();
    let array_slot: bool = kani::any();
    let claim_value = LegacyJsonValue::default().with_kind(Kind::BooleanValue(kani::any()));
    let disclosure = ManuallyDrop::new(if array_disclosure {
        DisclosureKind::ArrayElement { claim_value }
    } else {
        DisclosureKind::ObjectProperty {
            claim_name: "a".to_owned(),
            claim_value,
        }
    });
    let matched = supplied.then_some(&*disclosure);
    let result = if array_slot {
        select_disclosed_array_value(matched)
    } else {
        select_disclosed_object_claim(matched, false, |_| false)
            .map(|selection| selection.map(|(_, value)| value))
    };
    if !supplied {
        assert_eq!(result, Ok(None));
    } else if array_slot != array_disclosure {
        assert_eq!(
            ((result).err().map(IdentityReason::from)),
            Some(IdentityReason::from(
                SdJwtEnvelopeError::InvalidDisclosureFormat
            ))
        );
    } else {
        let expected = match &*disclosure {
            DisclosureKind::ArrayElement { claim_value }
            | DisclosureKind::ObjectProperty { claim_value, .. } => claim_value,
        };
        assert!(matches!(result, Ok(Some(value)) if ptr::eq(value, expected)));
    }
    kani::cover!(array_slot && matches!(result, Ok(Some(_))));
    kani::cover!(!array_slot && matches!(result, Ok(Some(_))));
    kani::cover!(result.is_err());
    kani::cover!(matches!(result, Ok(None)));
}
