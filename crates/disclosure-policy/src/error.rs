// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<VpPolicyError> for IdentityCoreErrorReason {
    fn from(error: VpPolicyError) -> Self {
        match error {
            VpPolicyError::InvalidBinding | VpPolicyError::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_BINDING_FAILED
            }
            VpPolicyError::AlgorithmNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            VpPolicyError::PresentationFormatNotAllowed | VpPolicyError::ClaimsetNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT
            }
            VpPolicyError::ClaimRegistryInvalid
            | VpPolicyError::RequiredClaimInvalid
            | VpPolicyError::MissingClaim
            | VpPolicyError::UnexpectedDisclosure
            | VpPolicyError::DisclosureModeNotAllowed
            | VpPolicyError::PredicateNotSatisfied => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_POLICY_NOT_SATISFIED
            }
            VpPolicyError::CredentialRevoked => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_REVOKED
            }
            VpPolicyError::CredentialSuspended => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_SUSPENDED
            }
            VpPolicyError::StatusCheckFailed | VpPolicyError::StatusTooOld => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED
            }
            VpPolicyError::QeaaLevelInsufficient
            | VpPolicyError::QeaaRequired
            | VpPolicyError::QeaaProfileMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_AUDIT_EVIDENCE_INVALID
            }
            VpPolicyError::ProofInvalid => Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF,
            VpPolicyError::ZkDerivationUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_ZK_UNSUPPORTED_CIRCUIT
            }
            VpPolicyError::PolicyMisconfiguration => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_POLICY_NOT_SATISFIED
            }
        }
    }
}

impl From<&PolicyDecision> for IdentityCoreErrorReason {
    fn from(decision: &PolicyDecision) -> Self {
        match decision {
            PolicyDecision::Accept => Self::IDENTITY_CORE_ERROR_REASON_UNSPECIFIED,
            PolicyDecision::Reject(reasons) => reasons
                .first()
                .copied()
                .map(IdentityCoreErrorReason::from)
                .unwrap_or(Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_POLICY_NOT_SATISFIED),
        }
    }
}

impl From<PolicyProjectionError> for IdentityCoreErrorReason {
    fn from(error: PolicyProjectionError) -> Self {
        match error {
            PolicyProjectionError::InvalidRecord
            | PolicyProjectionError::InvalidLabel
            | PolicyProjectionError::InvalidOperand => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            PolicyProjectionError::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;

    #[test]
    fn record_failures_keep_their_boundary_reason() {
        assert_eq!(
            IdentityCoreErrorReason::from(PolicyProjectionError::InvalidRecord),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
        );
        assert_eq!(
            IdentityCoreErrorReason::from(PolicyProjectionError::InvalidLabel),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
        );
        assert_eq!(
            IdentityCoreErrorReason::from(PolicyProjectionError::InvalidOperand),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
        );
        assert_eq!(
            IdentityCoreErrorReason::from(PolicyProjectionError::ResourceLimit),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
        );
    }
}
