// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/proof_models_api.rs");

include!("generated/proof_methods_api.rs");

impl DataIntegrityCryptosuite {
    fn from_did_me_label_impl(label: &str) -> Result<Self, DataIntegrityProofError> {
        match label {
            "es256-jws-cid-2025" => Ok(Self::Es256JwsCid2025),
            "slh-dsa-sha2-128s-jws-cid-2026" => Ok(Self::SlhDsaSha2_128sJwsCid2026),
            "slh-dsa-sha2-256s-jws-cid-2026" => Ok(Self::SlhDsaSha2_256sJwsCid2026),
            _ => Err(DataIntegrityProofError::UnsupportedCryptosuite),
        }
    }

    const fn did_me_label_impl(self) -> &'static str {
        match self {
            Self::Es256JwsCid2025 => "es256-jws-cid-2025",
            Self::SlhDsaSha2_128sJwsCid2026 => "slh-dsa-sha2-128s-jws-cid-2026",
            Self::SlhDsaSha2_256sJwsCid2026 => "slh-dsa-sha2-256s-jws-cid-2026",
        }
    }
}

impl From<DataIntegrityProofError> for IdentityCoreErrorReason {
    fn from(reason: DataIntegrityProofError) -> Self {
        match reason {
            DataIntegrityProofError::Upstream(failure) => failure.context(),            DataIntegrityProofError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DATA_INTEGRITY_PROOF_INVALID_INPUT
            }
            DataIntegrityProofError::UnsupportedCryptosuite => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DATA_INTEGRITY_PROOF_UNSUPPORTED_CRYPTOSUITE
            }
            DataIntegrityProofError::CryptosuiteFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DATA_INTEGRITY_PROOF_CRYPTOSUITE_FAILED
            }
        }
    }
}

include!("generated/proof_operations_api.rs");

const fn data_integrity_proof_status_impl() -> DataIntegrityProofStatus {
    DataIntegrityProofStatus::Active
}

impl From<crate::suites::es256_jws_cid_2025::Es256JwsCid2025Error> for DataIntegrityProofError {
    fn from(error: crate::suites::es256_jws_cid_2025::Es256JwsCid2025Error) -> Self {
        if let crate::suites::es256_jws_cid_2025::Es256JwsCid2025Error::Upstream(failure) = error {
            return Self::Upstream(failure);
        }
        DataIntegrityProofError::CryptosuiteFailed
    }
}

#[cfg(test)]
#[path = "proof_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for DataIntegrityProofError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput | Self::UnsupportedCryptosuite | Self::CryptosuiteFailed => None,
        }
    }
}

impl DataIntegrityProofError {
    fn from_component_impl(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(context))),
            None => context,
        }
    }
}

impl From<DataIntegrityProofError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: DataIntegrityProofError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
