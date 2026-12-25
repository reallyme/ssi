// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

include!("generated/error_methods_api.rs");

impl CompactJwsVerificationError {
    const fn new_impl(reason: CompactJwsVerificationErrorReason) -> Self {
        Self {
            reason,
            upstream: None,
        }
    }

    const fn with_upstream_impl(
        reason: CompactJwsVerificationErrorReason,
        upstream: reallyme_ssi_proto::upstream_failure::UpstreamFailure,
    ) -> Self {
        Self {
            reason,
            upstream: Some(upstream),
        }
    }

    const fn reason_impl(self) -> CompactJwsVerificationErrorReason {
        self.reason
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for CompactJwsVerificationError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        self.upstream
    }
}

impl JadesError {
    const fn new_impl(reason: JadesErrorReason) -> Self {
        Self {
            reason,
            upstream: None,
        }
    }

    const fn reason_impl(self) -> JadesErrorReason {
        self.reason
    }
}

impl From<JadesErrorReason> for IdentityCoreErrorReason {
    fn from(reason: JadesErrorReason) -> Self {
        match reason {
            JadesErrorReason::InvalidCompactSerialization => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_COMPACT_SERIALIZATION
            }
            JadesErrorReason::InvalidProtectedHeader => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_PROTECTED_HEADER
            }
            JadesErrorReason::UnsupportedSignatureAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_UNSUPPORTED_SIGNATURE_ALGORITHM
            }
            JadesErrorReason::InvalidSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_SIGNATURE
            }
            JadesErrorReason::MissingClaimedSigningTime => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_MISSING_CLAIMED_SIGNING_TIME
            }
            JadesErrorReason::InvalidClaimedSigningTime => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_CLAIMED_SIGNING_TIME
            }
            JadesErrorReason::SigningTimeOutsidePolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_SIGNING_TIME_OUTSIDE_POLICY
            }
            JadesErrorReason::MissingSigningCertificateReference => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_MISSING_SIGNING_CERTIFICATE_REFERENCE
            }
            JadesErrorReason::InvalidCertificateReference => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_CERTIFICATE_REFERENCE
            }
            JadesErrorReason::UnsupportedDigestAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_UNSUPPORTED_DIGEST_ALGORITHM
            }
            JadesErrorReason::SigningCertificateMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_SIGNING_CERTIFICATE_MISMATCH
            }
            JadesErrorReason::InvalidSigningCertificate => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_SIGNING_CERTIFICATE
            }
            JadesErrorReason::CertificatePathRejected => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_CERTIFICATE_PATH_REJECTED
            }
            JadesErrorReason::CertificatePathIndeterminate => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_CERTIFICATE_PATH_INDETERMINATE
            }
            JadesErrorReason::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_RESOURCE_LIMIT
            }
        }
    }
}

impl JadesError {
    pub(crate) fn with_upstream(
        reason: JadesErrorReason,
        upstream: reallyme_ssi_proto::upstream_failure::UpstreamFailure,
    ) -> Self {
        Self {
            reason,
            upstream: Some(upstream),
        }
    }
}
impl From<JadesError> for IdentityCoreErrorReason {
    fn from(error: JadesError) -> Self {
        error.reason.into()
    }
}
impl From<JadesError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: JadesError) -> Self {
        match error.upstream {
            Some(failure) => failure.into(),
            None => IdentityCoreErrorReason::from(error).into(),
        }
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for JadesError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        self.upstream
    }
}
