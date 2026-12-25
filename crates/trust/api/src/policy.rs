// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use identity_trust_tsl_core::{TrustServiceStatus, TrustServiceType};

use crate::{TrustApiError, TrustPolicyErrorReason, TrustPolicyId};

include!("generated/policy_models_api.rs");

include!("generated/policy_operations_api.rs");

fn map_trust_policy_to_profile_impl(
    policy_id: TrustPolicyId,
) -> Result<TrustPolicyRequirements, TrustApiError> {
    match policy_id {
        TrustPolicyId::EuQeaaV1 => Ok(TrustPolicyRequirements {
            required_service_type: TrustServiceType::QualifiedElectronicAttestation,
            allowed_statuses: vec![TrustServiceStatus::Granted],
        }),
        _ => Err(TrustApiError::Policy(
            TrustPolicyErrorReason::UnknownTrustPolicy,
        )),
    }
}
