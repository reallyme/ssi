// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// did:me identity envelope profile constraints.
#[path = "did_me.rs"]
pub mod did_me;
/// EU PID identity envelope profile constraints.
#[path = "eu_pid.rs"]
pub mod eu_pid;
/// OpenID4VC identity envelope profile constraints.
#[path = "openid4vc.rs"]
pub mod openid4vc;

pub use did_me::enforce_did_me_profile;
pub use eu_pid::enforce_eu_pid_profile;
pub use openid4vc::enforce_openid4vc_profile;

include!("generated/profile_models_api.rs");

include!("generated/profile_result_api.rs");

include!("generated/profile_domain_api.rs");

impl From<EnvelopeProfileInvalidReason> for IdentityCoreErrorReason {
    fn from(reason: EnvelopeProfileInvalidReason) -> Self {
        match reason {
            EnvelopeProfileInvalidReason::MissingFormat => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_FORMAT
            }
            EnvelopeProfileInvalidReason::MissingCredentialProfile => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_CREDENTIAL_PROFILE
            }
            EnvelopeProfileInvalidReason::MissingClaimsetId => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_CLAIMSET_ID
            }
            EnvelopeProfileInvalidReason::MissingIssuer => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_ISSUER
            }
            EnvelopeProfileInvalidReason::MissingSubject => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_SUBJECT
            }
            EnvelopeProfileInvalidReason::InvalidValidityWindow => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_INVALID_VALIDITY_WINDOW
            }
            EnvelopeProfileInvalidReason::UnsupportedEnvelopeFormat => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_UNSUPPORTED_ENVELOPE_FORMAT
            }
            EnvelopeProfileInvalidReason::UnsupportedCredentialProfile => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_UNSUPPORTED_CREDENTIAL_PROFILE
            }
            EnvelopeProfileInvalidReason::UnsupportedClaimset => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_UNSUPPORTED_CLAIMSET
            }
            EnvelopeProfileInvalidReason::MissingVct => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_VCT
            }
            EnvelopeProfileInvalidReason::MissingStatusMetadata => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_STATUS_METADATA
            }
            EnvelopeProfileInvalidReason::MissingQeaaMetadata => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_MISSING_QEAA_METADATA
            }
            EnvelopeProfileInvalidReason::InvalidDidMeBinding
            | EnvelopeProfileInvalidReason::MissingDidMethod => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_INVALID_DID_ME_BINDING
            }
            EnvelopeProfileInvalidReason::UnsupportedDidMeCryptosuite
            | EnvelopeProfileInvalidReason::MissingDidMeCryptosuite => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ENVELOPE_PROFILE_UNSUPPORTED_DID_ME_CRYPTOSUITE
            }
        }
    }
}

impl From<EnvelopeProfileError> for IdentityCoreErrorReason {
    fn from(reason: EnvelopeProfileError) -> Self {
        match reason {
            EnvelopeProfileError::InvalidInput(reason) => reason.into(),
        }
    }
}

pub(crate) const DID_ME_METHOD: &str = "did:me";
pub(crate) const DID_ME_PREFIX: &str = "did:me:";
pub(crate) const DID_ME_CRYPTOSUITE: &str = "es256-jws-cid-2025";
pub(crate) const EU_PID_CLAIMSET: &str = "eu.pid.v1";
pub(crate) const EU_AGE_CLAIMSET: &str = "eu.age.v1";
pub(crate) const EU_TAX_CLAIMSET: &str = "eu.tax.v1";
pub(crate) const EU_PASSPORT_CLAIMSET: &str = "eu.passport.v1";

pub(crate) type Result<T> = core::result::Result<T, EnvelopeProfileError>;

pub(crate) fn invalid(reason: EnvelopeProfileInvalidReason) -> EnvelopeProfileError {
    EnvelopeProfileError::InvalidInput(reason)
}

pub(crate) fn validate_common(input: &EnvelopeProfileInput<'_>) -> Result<()> {
    if matches!(input.format, EnvelopeFormat::Unspecified) {
        return Err(invalid(EnvelopeProfileInvalidReason::MissingFormat));
    }
    if matches!(input.credential_profile, CredentialProfile::Unspecified) {
        return Err(invalid(
            EnvelopeProfileInvalidReason::MissingCredentialProfile,
        ));
    }
    if input.claimset_id.trim().is_empty() {
        return Err(invalid(EnvelopeProfileInvalidReason::MissingClaimsetId));
    }
    if input.issuer.trim().is_empty() {
        return Err(invalid(EnvelopeProfileInvalidReason::MissingIssuer));
    }
    if input.subject.trim().is_empty() {
        return Err(invalid(EnvelopeProfileInvalidReason::MissingSubject));
    }
    if let (Some(valid_from), Some(valid_until)) = (input.valid_from_unix, input.valid_until_unix) {
        if valid_until <= valid_from {
            return Err(invalid(EnvelopeProfileInvalidReason::InvalidValidityWindow));
        }
    }

    Ok(())
}

pub(crate) fn require_status(input: &EnvelopeProfileInput<'_>) -> Result<()> {
    if input.status_present {
        Ok(())
    } else {
        Err(invalid(EnvelopeProfileInvalidReason::MissingStatusMetadata))
    }
}

pub(crate) fn require_validity_window(input: &EnvelopeProfileInput<'_>) -> Result<()> {
    let (Some(valid_from), Some(valid_until)) = (input.valid_from_unix, input.valid_until_unix)
    else {
        return Err(invalid(EnvelopeProfileInvalidReason::InvalidValidityWindow));
    };
    if valid_until <= valid_from {
        return Err(invalid(EnvelopeProfileInvalidReason::InvalidValidityWindow));
    }

    Ok(())
}

pub(crate) fn require_vct_for_sd_jwt(input: &EnvelopeProfileInput<'_>) -> Result<()> {
    if !matches!(input.format, EnvelopeFormat::DcSdJwt) {
        return Ok(());
    }
    if input.vct.is_some_and(|vct| !vct.trim().is_empty()) {
        Ok(())
    } else {
        Err(invalid(EnvelopeProfileInvalidReason::MissingVct))
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;
