// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    validate_disclosed_requirement, ClaimsError, DisclosureMode, RequiredClaim, VpPolicyError,
};
use crate::{disclosure::DisclosedClaim, PredicateOperand};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(17)]
fn policy_requires_the_exact_claim_mode_and_authenticated_operand() {
    const REQUIRED: &str = "/claims/a/0";
    let exact_path: bool = kani::any();
    let parent: bool = kani::any();
    let required_value: u64 = kani::any();
    let offered_value: u64 = kani::any();
    let reveal: bool = kani::any();
    let registry_allows: bool = kani::any();
    let requirement = RequiredClaim {
        claim_path: REQUIRED.to_owned(),
        mode: DisclosureMode::Gte,
        operand: PredicateOperand::Threshold(required_value),
    };
    let path = if exact_path {
        REQUIRED
    } else if parent {
        "/claims/a"
    } else {
        "/claims/a/~20"
    };
    let disclosure = DisclosedClaim {
        claim_path: path.to_owned(),
        mode: if reveal {
            DisclosureMode::Reveal
        } else {
            DisclosureMode::Gte
        },
        operand: if reveal {
            PredicateOperand::None
        } else {
            PredicateOperand::Threshold(offered_value)
        },
    };
    let mut called = false;
    let result = validate_disclosed_requirement(&requirement, &[disclosure], |path, mode| {
        called = true;
        assert_eq!(path, REQUIRED);
        assert_eq!(
            mode,
            if reveal {
                DisclosureMode::Reveal
            } else {
                DisclosureMode::Gte
            }
        );
        if registry_allows {
            Ok(())
        } else {
            Err(ClaimsError::DisclosureNotAllowed)
        }
    });
    assert_eq!(called, exact_path);
    if !exact_path {
        assert!(matches!(result, Err(VpPolicyError::MissingClaim)));
    } else if !registry_allows {
        assert!(matches!(result, Err(VpPolicyError::DisclosureNotAllowed)));
    } else if reveal || required_value != offered_value {
        assert!(matches!(result, Err(VpPolicyError::PredicateNotSatisfied)));
    } else {
        assert!(result.is_ok());
    }
    kani::cover!(!exact_path && parent && result.is_err());
    kani::cover!(!exact_path && !parent && result.is_err());
    kani::cover!(
        exact_path
            && registry_allows
            && !reveal
            && required_value != offered_value
            && result.is_err()
    );
    kani::cover!(exact_path && registry_allows && reveal && result.is_err());
    kani::cover!(exact_path && !registry_allows && result.is_err());
    kani::cover!(result.is_ok());
}
