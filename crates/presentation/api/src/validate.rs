// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_disclosure_policy::{evaluate, EvaluationContext, PolicyDecision, VpPolicy};

use crate::error::VpApiError;
use crate::report::VpVerificationReport;

include!("generated/validate_operations_api.rs");

fn validate_vp_impl(policy: &VpPolicy, ctx: &EvaluationContext<'_>) -> VpVerificationReport {
    match evaluate(policy, ctx) {
        PolicyDecision::Accept => VpVerificationReport::accepted(),
        PolicyDecision::Reject(errors) => VpVerificationReport::rejected(errors),
        _ => VpVerificationReport::rejected(vec![
            reallyme_disclosure_policy::VpPolicyError::ProofInvalid,
        ]),
    }
}

fn validate_vp_strict_impl(
    policy: &VpPolicy,
    ctx: &EvaluationContext<'_>,
) -> Result<(), VpApiError> {
    match validate_vp(policy, ctx) {
        report if report.is_accepted() => Ok(()),
        report => Err(VpApiError::PolicyRejected(report.into_errors())),
    }
}
