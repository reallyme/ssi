// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<TrustProtoError> for IdentityCoreErrorReason {
    fn from(error: TrustProtoError) -> Self {
        match error {
            TrustProtoError::UnknownDecisionFailure => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_DECISION_FAILURE
            }
            TrustProtoError::UnknownAuthorizationPurpose => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_AUTHORIZATION_PURPOSE
            }
            TrustProtoError::UnknownDecisionOutcome => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_DECISION_OUTCOME
            }
            TrustProtoError::UnknownTrustPurpose => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_TRUST_PURPOSE
            }
            TrustProtoError::UnknownTrustPolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_TRUST_POLICY
            }
            TrustProtoError::UnknownTrustAnchorKind => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_TRUST_ANCHOR_KIND
            }
            TrustProtoError::UnknownCertificateStatus => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_CERTIFICATE_STATUS
            }
            TrustProtoError::UnknownCertificatePosition => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_CERTIFICATE_POSITION
            }
            TrustProtoError::InvalidDecisionEvidence => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INVALID_DECISION_EVIDENCE
            }
            TrustProtoError::InconsistentDecisionOutcome => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INCONSISTENT_DECISION_OUTCOME
            }
            TrustProtoError::InconsistentPurposePolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INCONSISTENT_PURPOSE_POLICY
            }
            TrustProtoError::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_RESOURCE_LIMIT
            }
        }
    }
}
