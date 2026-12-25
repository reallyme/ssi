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
    select_array_slot, validate_disclosed_claim_name, validate_new_digest, ArrayValue,
    DisclosureContent, IetfSdJwtVcError, ValuePosition,
};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
// Root policy can compare all eight non-selectively disclosable names.
#[kani::unwind(9)]
fn object_reconstruction_does_not_overwrite_an_existing_claim() {
    let visible_name: bool = kani::any();
    let disclosed_name: bool = kani::any();
    let has_existing: bool = kani::any();
    let nested: bool = kani::any();
    let existing = if visible_name { "a" } else { "b" };
    let candidate = if disclosed_name { "a" } else { "b" };
    let position = if nested {
        ValuePosition::Nested
    } else {
        ValuePosition::Root
    };
    let mut checked = false;
    let result = validate_disclosed_claim_name(position, candidate, |name| {
        checked = true;
        assert_eq!(name, candidate);
        has_existing && existing == name
    });

    let collision = has_existing && visible_name == disclosed_name;
    assert!(checked);
    assert_eq!(result.is_ok(), !collision);
    assert!(matches!(
        result,
        Ok(()) | Err(IetfSdJwtVcError::DuplicateClaimKey)
    ));
    kani::cover!(collision && result.is_err());
    kani::cover!(has_existing && !collision && result.is_ok());
    kani::cover!(!has_existing && result.is_ok());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn array_reconstruction_selects_the_original_or_committed_json_value() {
    let visible: bool = kani::any();
    let supplied: bool = kani::any();
    let wrong_kind: bool = kani::any();
    let claim = LegacyJsonValue::default().with_kind(Kind::BooleanValue(kani::any()));
    let disclosure = ManuallyDrop::new(if wrong_kind {
        DisclosureContent::ObjectProperty {
            name: "a".to_owned(),
            value: claim,
        }
    } else {
        DisclosureContent::ArrayElement { value: claim }
    });
    let item =
        ManuallyDrop::new(LegacyJsonValue::default().with_kind(Kind::BooleanValue(kani::any())));
    let digest = (!visible).then_some("x");
    let mut looked_up = false;
    let result = select_array_slot(&item, digest, |digest| {
        looked_up = true;
        assert_eq!(digest, "x");
        supplied.then_some(&*disclosure)
    });

    assert_eq!(looked_up, !visible);
    match (visible, supplied, wrong_kind, &result) {
        (true, _, _, Ok(ArrayValue::Visible(value))) => {
            assert!(ptr::eq(*value, &*item));
        }
        (false, false, _, Ok(ArrayValue::Hidden)) => {}
        (false, true, true, Err(IetfSdJwtVcError::InvalidDisclosure)) => {}
        (false, true, false, Ok(ArrayValue::Disclosed(value))) => {
            let DisclosureContent::ArrayElement { value: expected } = &*disclosure else {
                assert!(false, "the fixture must supply an array disclosure");
                return;
            };
            assert!(ptr::eq(*value, expected));
        }
        _ => assert!(
            false,
            "array selection must preserve the matched slot and disclosure kind"
        ),
    }
    kani::cover!(matches!(&result, Ok(ArrayValue::Visible(_))));
    kani::cover!(matches!(&result, Ok(ArrayValue::Disclosed(_))));
    kani::cover!(matches!(&result, Ok(ArrayValue::Hidden)));
    kani::cover!(
        (result.as_ref().err().copied().map(IdentityReason::from)
            == Some(IdentityReason::from(IetfSdJwtVcError::InvalidDisclosure)))
    );
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn digest_registration_rejects_empty_and_previously_registered_commitments() {
    let empty: bool = kani::any();
    let previously_registered: bool = kani::any();
    let mut inserted = false;
    let result = validate_new_digest(empty, || {
        inserted = true;
        !previously_registered
    });

    assert_eq!(result.is_ok(), !empty && !previously_registered);
    assert_eq!(inserted, !empty);
    assert!(matches!(
        result,
        Ok(()) | Err(IetfSdJwtVcError::InvalidSdClaim)
    ));
    kani::cover!(!empty && previously_registered && result.is_err());
    kani::cover!(empty && !inserted && result.is_err());
    kani::cover!(result.is_ok());
}
