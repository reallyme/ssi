// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::CredentialIssueProviderError;

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<CredentialIssueProviderError> for IdentityCoreErrorReason {
    fn from(error: CredentialIssueProviderError) -> Self {
        match error {
            CredentialIssueProviderError::CapabilityUnsupported => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_ISSUE_PROVIDER_CAPABILITY_UNSUPPORTED
            }
            CredentialIssueProviderError::PolicyViolation => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_ISSUE_PROVIDER_POLICY_VIOLATION
            }
            CredentialIssueProviderError::ProviderFailure => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_ISSUE_PROVIDER_PROVIDER_FAILURE
            }
            CredentialIssueProviderError::RevisionConflict => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_ISSUE_PROVIDER_REVISION_CONFLICT
            }
        }
    }
}

impl From<CredentialIssueProviderError> for IdentityStackError {
    fn from(error: CredentialIssueProviderError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
