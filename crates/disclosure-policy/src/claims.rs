// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential_claims::{
    validate_disclosure, validate_registry, ClaimsError, ClaimsRegistry,
};

use crate::{VpPolicy, VpPolicyError};

include!("generated/claims_operations_api.rs");

fn validate_policy_claims_against_registry_impl(
    policy: &VpPolicy,
    registry: &ClaimsRegistry,
) -> Result<(), VpPolicyError> {
    validate_registry(registry).map_err(map_registry_error)?;
    validate_claimset_allow_list(policy, registry)?;

    for required in &policy.required_claims {
        validate_disclosure(registry, required.claim_path.as_str(), required.mode)
            .map_err(map_required_claim_error)?;
    }

    Ok(())
}

fn validate_claimset_allow_list(
    policy: &VpPolicy,
    registry: &ClaimsRegistry,
) -> Result<(), VpPolicyError> {
    if let Some(allowed) = &policy.allowed_claimsets {
        if !allowed
            .iter()
            .any(|claimset_id| claimset_id == &registry.claimset_id)
        {
            return Err(VpPolicyError::ClaimsetNotAllowed);
        }
    }

    Ok(())
}

fn map_registry_error(_error: ClaimsError) -> VpPolicyError {
    VpPolicyError::ClaimRegistryInvalid
}

fn map_required_claim_error(error: ClaimsError) -> VpPolicyError {
    match error {
        ClaimsError::DisclosureNotAllowed | ClaimsError::PredicateNotAllowed => {
            VpPolicyError::DisclosureModeNotAllowed
        }
        ClaimsError::UnknownClaim | ClaimsError::InvalidInput(_) => {
            VpPolicyError::RequiredClaimInvalid
        }
        _ => VpPolicyError::RequiredClaimInvalid,
    }
}
