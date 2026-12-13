// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use super::metadata_policy::{FederationPolicyError, FederationPolicyReason};
use super::registry::{FederationRegistryError, FederationRegistryStoreError};

impl From<FederationPolicyError> for IdentityCoreErrorReason {
    fn from(error: FederationPolicyError) -> Self {
        match error.reason {
            FederationPolicyReason::InvalidDocument
            | FederationPolicyReason::InvalidOperatorValue => {
                Self::IDENTITY_CORE_ERROR_REASON_OAUTH_INVALID_SUBSTRATE
            }
            FederationPolicyReason::UnsupportedCriticalOperator
            | FederationPolicyReason::ConflictingPolicy
            | FederationPolicyReason::PolicyNotSatisfied => {
                Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION
            }
            FederationPolicyReason::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

impl From<FederationRegistryStoreError> for IdentityCoreErrorReason {
    fn from(error: FederationRegistryStoreError) -> Self {
        match error {
            FederationRegistryStoreError::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            FederationRegistryStoreError::InvalidRecord => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE
            }
        }
    }
}

impl From<FederationRegistryError> for IdentityCoreErrorReason {
    fn from(error: FederationRegistryError) -> Self {
        match error {
            FederationRegistryError::Conflict
            | FederationRegistryError::NotFound
            | FederationRegistryError::AlreadyRegistered
            | FederationRegistryError::Expired => Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE,
            FederationRegistryError::StatementBinding => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
            FederationRegistryError::Statement(source) => source.into(),
            FederationRegistryError::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            FederationRegistryError::KeyTransition => {
                Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION
            }
            FederationRegistryError::Store(source) => source.into(),
        }
    }
}
