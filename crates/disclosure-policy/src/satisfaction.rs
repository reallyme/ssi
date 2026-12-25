// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{PredicateOperand, RequiredClaim, VpPolicy, VpPolicyError};
use reallyme_vp_core::DisclosureMode;

include!("generated/satisfaction_result_api.rs");

include!("generated/satisfaction_models_api.rs");

include!("generated/satisfaction_operations_api.rs");

fn plan_satisfaction_impl(policy: &VpPolicy) -> Result<SatisfactionPlan, VpPolicyError> {
    if !requires_derivation(&policy.required_claims) {
        return Ok(SatisfactionPlan::Disclose(policy.required_claims.clone()));
    }

    if !policy.allow_zk {
        return Err(VpPolicyError::ZkDerivationUnavailable);
    }

    Ok(SatisfactionPlan::Derive(DerivationPlan {
        inputs: policy
            .required_claims
            .iter()
            .map(|claim| DerivationInput {
                claim_path: claim.claim_path.clone(),
                mode: claim.mode,
                operand: claim.operand.clone(),
            })
            .collect(),
    }))
}

fn requires_derivation(claims: &[RequiredClaim]) -> bool {
    claims
        .iter()
        .any(|claim| !matches!(claim.mode, DisclosureMode::Reveal))
}
