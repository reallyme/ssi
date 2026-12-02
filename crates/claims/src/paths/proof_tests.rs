// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::ClaimPathSegment;
use crate::values::select_path_claim;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn numeric_fields_and_array_indices_cannot_select_each_others_values() {
    let object: bool = kani::any();
    let field: bool = kani::any();
    let sibling: bool = kani::any();
    // Field and index are distinct parsed variants. The native corpus
    // checks canonical parsing before exercising this same dispatch.
    let segment = if field {
        ClaimPathSegment::Field(if sibling { "1" } else { "0" }.to_owned())
    } else {
        ClaimPathSegment::ArrayIndex(u32::from(sibling))
    };
    let result = select_path_claim(
        &segment,
        |name| {
            assert!(field);
            assert_eq!(name, if sibling { "1" } else { "0" });
            (object && name == "0").then_some(7)
        },
        |index| {
            assert!(!field);
            assert_eq!(index, u32::from(sibling));
            Ok((!object && index == 0).then_some(8))
        },
    )
    .expect("valid path step");
    assert_eq!(
        result,
        (!sibling && object == field).then_some(if object { 7 } else { 8 })
    );
    kani::cover!(object && field && result == Some(7));
    kani::cover!(!object && !field && result == Some(8));
    kani::cover!(object && !field && !sibling && result.is_none());
    kani::cover!(!object && field && !sibling && result.is_none());
    kani::cover!(sibling && object == field && result.is_none());
}
