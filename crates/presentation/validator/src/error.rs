// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_vp_policy::VpPolicyError;
use thiserror::Error;

/// Typed VP validation errors.
#[derive(Debug, Error)]
pub enum VpValidationError {
    /// Shared component failure retained with its presentation interpretation.
    #[error("presentation component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// The claimset is not supported by the selected verifier policy.
    #[error("unsupported claimset")]
    UnsupportedClaimset,

    /// Presentation binding failed or was not supplied.
    #[error("invalid binding")]
    InvalidBinding,

    /// Credential status checking failed.
    #[error("credential status check failed")]
    StatusCheckFailed,

    /// QEAA evidence was required but missing or invalid.
    #[error("QEAA compliance required")]
    QeaaRequired,

    /// A credential envelope was required for proof verification.
    #[error("missing credential envelope")]
    MissingCredentialEnvelope,

    /// Policy evaluation returned a decision this validator does not support.
    #[error("unsupported presentation policy decision")]
    UnsupportedPolicyDecision,

    /// Policy evaluation rejected the presentation.
    #[error("presentation rejected by policy")]
    PolicyRejected(Vec<VpPolicyError>),
}

impl From<&VpValidationError> for IdentityCoreErrorReason {
    fn from(error: &VpValidationError) -> Self {
        match error {
            VpValidationError::Upstream(failure) => failure.context(),
            VpValidationError::UnsupportedClaimset => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT
            }
            VpValidationError::InvalidBinding => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_BINDING_FAILED
            }
            VpValidationError::StatusCheckFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED
            }
            VpValidationError::QeaaRequired => {
                Self::IDENTITY_CORE_ERROR_REASON_AUDIT_EVIDENCE_INVALID
            }
            VpValidationError::MissingCredentialEnvelope => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ENVELOPE
            }
            VpValidationError::UnsupportedPolicyDecision => {
                Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION
            }
            VpValidationError::PolicyRejected(_) => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_POLICY_NOT_SATISFIED
            }
        }
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for VpValidationError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::UnsupportedClaimset
            | Self::InvalidBinding
            | Self::StatusCheckFailed
            | Self::QeaaRequired
            | Self::MissingCredentialEnvelope
            | Self::UnsupportedPolicyDecision
            | Self::PolicyRejected(_) => None,
        }
    }
}

impl From<VpValidationError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: VpValidationError) -> Self {
        match error {
            VpValidationError::Upstream(failure) => failure.into(),
            local => IdentityCoreErrorReason::from(&local).into(),
        }
    }
}
