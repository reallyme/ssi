// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use buffa::EnumValue;
use reallyme_disclosure_policy::VpPolicyError;
use reallyme_ssi_proto::generated::proto::identity::presentation::v1 as presentation_pb;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/report_models_api.rs");

impl From<VpReportProtoError> for IdentityCoreErrorReason {
    fn from(error: VpReportProtoError) -> Self {
        let _ = error;
        Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
    }
}

impl From<VpFailureClass> for presentation_pb::VpFailureClass {
    fn from(class: VpFailureClass) -> Self {
        match class {
            VpFailureClass::Binding => Self::VP_FAILURE_CLASS_BINDING,
            VpFailureClass::Expired => Self::VP_FAILURE_CLASS_EXPIRED,
            VpFailureClass::Algorithm => Self::VP_FAILURE_CLASS_ALGORITHM,
            VpFailureClass::Format => Self::VP_FAILURE_CLASS_FORMAT,
            VpFailureClass::Claims => Self::VP_FAILURE_CLASS_CLAIMS,
            VpFailureClass::Disclosure => Self::VP_FAILURE_CLASS_DISCLOSURE,
            VpFailureClass::Predicate => Self::VP_FAILURE_CLASS_PREDICATE,
            VpFailureClass::Status => Self::VP_FAILURE_CLASS_STATUS,
            VpFailureClass::Qeaa => Self::VP_FAILURE_CLASS_QEAA,
            VpFailureClass::Proof => Self::VP_FAILURE_CLASS_PROOF,
            VpFailureClass::Zk => Self::VP_FAILURE_CLASS_ZK,
        }
    }
}

impl TryFrom<EnumValue<presentation_pb::VpFailureClass>> for VpFailureClass {
    type Error = VpReportProtoError;

    fn try_from(value: EnumValue<presentation_pb::VpFailureClass>) -> Result<Self, Self::Error> {
        match value.to_i32() {
            1 => Ok(Self::Binding),
            2 => Ok(Self::Expired),
            3 => Ok(Self::Algorithm),
            4 => Ok(Self::Format),
            5 => Ok(Self::Claims),
            6 => Ok(Self::Disclosure),
            7 => Ok(Self::Predicate),
            8 => Ok(Self::Status),
            9 => Ok(Self::Qeaa),
            10 => Ok(Self::Proof),
            11 => Ok(Self::Zk),
            _ => Err(VpReportProtoError::UnknownFailureClass),
        }
    }
}

impl From<VpVerificationOutcome> for presentation_pb::VpVerificationOutcome {
    fn from(outcome: VpVerificationOutcome) -> Self {
        match outcome {
            VpVerificationOutcome::Accepted => Self::VP_VERIFICATION_OUTCOME_ACCEPTED,
            VpVerificationOutcome::Rejected => Self::VP_VERIFICATION_OUTCOME_REJECTED,
        }
    }
}

impl TryFrom<EnumValue<presentation_pb::VpVerificationOutcome>> for VpVerificationOutcome {
    type Error = VpReportProtoError;

    fn try_from(
        value: EnumValue<presentation_pb::VpVerificationOutcome>,
    ) -> Result<Self, Self::Error> {
        match value.to_i32() {
            1 => Ok(Self::Accepted),
            2 => Ok(Self::Rejected),
            _ => Err(VpReportProtoError::UnknownOutcome),
        }
    }
}

include!("generated/report_methods_api.rs");

impl VpVerificationReport {
    const fn outcome_impl(&self) -> VpVerificationOutcome {
        self.outcome
    }

    fn errors_impl(&self) -> &[VpPolicyError] {
        self.errors.as_slice()
    }

    fn into_errors_impl(self) -> Vec<VpPolicyError> {
        self.errors
    }
    /// Build an accepted report inside the verification pipeline.
    #[must_use]
    pub(crate) fn accepted() -> Self {
        Self {
            outcome: VpVerificationOutcome::Accepted,
            errors: Vec::new(),
        }
    }

    /// Build a rejected report inside the verification pipeline.
    #[must_use]
    pub(crate) fn rejected(errors: Vec<VpPolicyError>) -> Self {
        Self {
            outcome: VpVerificationOutcome::Rejected,
            errors,
        }
    }

    fn is_accepted_impl(&self) -> bool {
        self.outcome == VpVerificationOutcome::Accepted
    }

    fn is_rejected_impl(&self) -> bool {
        self.outcome == VpVerificationOutcome::Rejected
    }

    fn failure_classes_impl(&self) -> BTreeSet<VpFailureClass> {
        classify_failures(&self.errors)
    }

    fn to_proto_summary_impl(&self) -> presentation_pb::VpVerificationReport {
        presentation_pb::VpVerificationReport {
            outcome: EnumValue::from(presentation_pb::VpVerificationOutcome::from(self.outcome)),
            failure_classes: self
                .failure_classes()
                .into_iter()
                .map(presentation_pb::VpFailureClass::from)
                .map(EnumValue::from)
                .collect(),
            ..presentation_pb::VpVerificationReport::default()
        }
    }
}

include!("generated/report_operations_api.rs");

fn classify_failures_impl(errors: &[VpPolicyError]) -> BTreeSet<VpFailureClass> {
    let mut classes = BTreeSet::new();

    for error in errors {
        let class = match error {
            VpPolicyError::InvalidBinding => VpFailureClass::Binding,
            VpPolicyError::Expired => VpFailureClass::Expired,
            VpPolicyError::AlgorithmNotAllowed => VpFailureClass::Algorithm,
            VpPolicyError::PresentationFormatNotAllowed => VpFailureClass::Format,
            VpPolicyError::ClaimsetNotAllowed
            | VpPolicyError::ClaimRegistryInvalid
            | VpPolicyError::RequiredClaimInvalid
            | VpPolicyError::MissingClaim => VpFailureClass::Claims,
            VpPolicyError::DisclosureModeNotAllowed | VpPolicyError::UnexpectedDisclosure => {
                VpFailureClass::Disclosure
            }
            VpPolicyError::PredicateNotSatisfied => VpFailureClass::Predicate,
            VpPolicyError::CredentialRevoked
            | VpPolicyError::CredentialSuspended
            | VpPolicyError::StatusCheckFailed
            | VpPolicyError::StatusTooOld => VpFailureClass::Status,
            VpPolicyError::QeaaLevelInsufficient
            | VpPolicyError::QeaaRequired
            | VpPolicyError::QeaaProfileMismatch => VpFailureClass::Qeaa,
            VpPolicyError::ProofInvalid => VpFailureClass::Proof,
            VpPolicyError::ZkDerivationUnavailable => VpFailureClass::Zk,
            _ => VpFailureClass::Proof,
        };

        classes.insert(class);
    }

    classes
}

#[cfg(test)]
#[path = "report_proto_report_tests.rs"]
mod proto_report_tests;
