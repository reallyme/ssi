// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// Current Data Integrity proof implementation status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DataIntegrityProofStatus {
    /// At least one typed Data Integrity cryptosuite is active.
    Active,
}

/// Supported Data Integrity cryptosuites.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DataIntegrityCryptosuite {
    /// ReallyMe did:me proof over the current core CID.
    Es256JwsCid2025,
    /// Pure SLH-DSA-SHA2-128s proof over a did:me v1 current core CID.
    SlhDsaSha2_128sJwsCid2026,
    /// Pure SLH-DSA-SHA2-256s proof over a did:me v1 current core CID.
    SlhDsaSha2_256sJwsCid2026,
}

impl DataIntegrityCryptosuite {
    /// Resolve the exact cryptosuite label defined by the did:me v1 specification.
    pub fn from_did_me_label(label: &str) -> Result<Self, DataIntegrityProofError> {
        match label {
            "es256-jws-cid-2025" => Ok(Self::Es256JwsCid2025),
            "slh-dsa-sha2-128s-jws-cid-2026" => Ok(Self::SlhDsaSha2_128sJwsCid2026),
            "slh-dsa-sha2-256s-jws-cid-2026" => Ok(Self::SlhDsaSha2_256sJwsCid2026),
            _ => Err(DataIntegrityProofError::UnsupportedCryptosuite),
        }
    }

    /// The cryptosuite label written to the proof object.
    pub const fn did_me_label(self) -> &'static str {
        match self {
            Self::Es256JwsCid2025 => "es256-jws-cid-2025",
            Self::SlhDsaSha2_128sJwsCid2026 => "slh-dsa-sha2-128s-jws-cid-2026",
            Self::SlhDsaSha2_256sJwsCid2026 => "slh-dsa-sha2-256s-jws-cid-2026",
        }
    }
}

/// Error for Data Integrity proof operations.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DataIntegrityProofError {
    /// Component-owned failure retained by the selected cryptosuite.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),
    /// Signing or verification input is structurally invalid.
    #[error("invalid Data Integrity proof input")]
    InvalidInput,

    /// The requested cryptosuite is not supported by this crate.
    #[error("unsupported Data Integrity cryptosuite")]
    UnsupportedCryptosuite,

    /// The selected cryptosuite rejected signing or verification.
    #[error("Data Integrity cryptosuite operation failed")]
    CryptosuiteFailed,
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

/// Return the current Data Integrity proof implementation status.
pub const fn data_integrity_proof_status() -> DataIntegrityProofStatus {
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
    /// Reinterprets a local operation without discarding component provenance.
    pub fn from_component(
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
