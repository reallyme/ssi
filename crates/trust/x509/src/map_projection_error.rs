// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::projections::{ProjectionError, ProjectionErrorReason};

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<ProjectionErrorReason> for IdentityCoreErrorReason {
    fn from(error: ProjectionErrorReason) -> Self {
        match error {
            ProjectionErrorReason::InvalidDer => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_INVALID_DER
            }
            ProjectionErrorReason::InvalidStringEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_INVALID_STRING_ENCODING
            }
            ProjectionErrorReason::DuplicateExtension => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_DUPLICATE_EXTENSION
            }
            ProjectionErrorReason::CertificateTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_CERTIFICATE_TOO_LARGE
            }
            ProjectionErrorReason::TooManyExtensions => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_TOO_MANY_EXTENSIONS
            }
            ProjectionErrorReason::TooManyNameAttributes => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_TOO_MANY_NAME_ATTRIBUTES
            }
            ProjectionErrorReason::TooManyGeneralNames => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_TOO_MANY_GENERAL_NAMES
            }
            ProjectionErrorReason::TooManyDistributionPoints => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_TOO_MANY_DISTRIBUTION_POINTS
            }
            ProjectionErrorReason::TooManyAccessDescriptions => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_TOO_MANY_ACCESS_DESCRIPTIONS
            }
            ProjectionErrorReason::DerComplexityLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_PROJECTION_DER_COMPLEXITY_LIMIT
            }
        }
    }
}

impl From<ProjectionError> for IdentityCoreErrorReason {
    fn from(error: ProjectionError) -> Self {
        error.reason.into()
    }
}

impl From<ProjectionError> for IdentityStackError {
    fn from(error: ProjectionError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}

impl From<ProjectionErrorReason> for IdentityStackError {
    fn from(error: ProjectionErrorReason) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
