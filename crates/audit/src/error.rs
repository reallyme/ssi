// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_api.rs");

impl From<QeaaInvalidReason> for IdentityCoreErrorReason {
    fn from(reason: QeaaInvalidReason) -> Self {
        match reason {
            QeaaInvalidReason::MissingField(_) => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_MISSING_FIELD
            }
            QeaaInvalidReason::InvalidField(_) => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_INVALID_FIELD
            }
            QeaaInvalidReason::FieldTooLarge(_) => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_FIELD_TOO_LARGE
            }
            QeaaInvalidReason::UnsupportedQtspRole => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_UNSUPPORTED_QTSP_ROLE
            }
            QeaaInvalidReason::UnsupportedIssuerCredentialKind => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_UNSUPPORTED_ISSUER_CREDENTIAL_KIND
            }
            QeaaInvalidReason::UnsupportedKeyProtection => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_UNSUPPORTED_KEY_PROTECTION
            }
            QeaaInvalidReason::InsufficientIdentityProofingLevel => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_INSUFFICIENT_IDENTITY_PROOFING_LEVEL
            }
            QeaaInvalidReason::UnsupportedStatusMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_UNSUPPORTED_STATUS_METHOD
            }
            QeaaInvalidReason::InvalidAuditPeriod => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_INVALID_AUDIT_PERIOD
            }
            QeaaInvalidReason::AuditPeriodNotEffective => {
                Self::IDENTITY_CORE_ERROR_REASON_QEAA_AUDIT_PERIOD_NOT_EFFECTIVE
            }
        }
    }
}

impl From<QeaaComplianceError> for IdentityCoreErrorReason {
    fn from(error: QeaaComplianceError) -> Self {
        match error {
            QeaaComplianceError::InvalidInput(reason) => reason.into(),
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
