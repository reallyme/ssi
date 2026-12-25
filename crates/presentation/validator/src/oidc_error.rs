// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_vp_policy::PolicyDecision;

use crate::error::VpValidationError;

include!("generated/oidc_error_operations_api.rs");

fn map_policy_decision_impl(decision: PolicyDecision) -> Result<(), VpValidationError> {
    match decision {
        PolicyDecision::Accept => Ok(()),
        PolicyDecision::Reject(errs) => Err(VpValidationError::PolicyRejected(errs)),
        // Only an explicitly understood acceptance can authorize a presentation.
        _ => Err(VpValidationError::UnsupportedPolicyDecision),
    }
}

#[cfg(test)]
#[path = "oidc_error_tests.rs"]
mod tests;
