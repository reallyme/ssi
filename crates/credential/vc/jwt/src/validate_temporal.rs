// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::LegacyVcJwtPayload;

use crate::VcJwtError;

include!("generated/validate_temporal_symbols_api.rs");

include!("generated/validate_temporal_result_api.rs");

/// Reject verification options that would disable or distort time checks.
pub(crate) fn validate_verification_options(
    options: &VcJwtVerificationOptions,
) -> Result<(), VcJwtError> {
    if options.now_unix == 0 || options.clock_skew_seconds > MAX_VC_JWT_CLOCK_SKEW_SECONDS {
        return Err(VcJwtError::InvalidVerificationTime);
    }
    Ok(())
}

/// Validates `exp`, `nbf`, and `iat` against the verifier's current time.
///
/// Each claim is optional, but when present it must be a non-negative
/// NumericDate, `exp` must follow `nbf`, and every claim must satisfy the
/// verification window widened by the configured clock skew.
pub(crate) fn validate_vc_jwt_temporal_claims(
    payload: &LegacyVcJwtPayload,
    options: &VcJwtVerificationOptions,
) -> Result<(), VcJwtError> {
    validate_verification_options(options)?;

    let expires = numeric_date(payload.exp)?;
    let not_before = numeric_date(payload.nbf)?;
    let issued_at = numeric_date(payload.iat)?;

    if let (Some(not_before), Some(expires)) = (not_before, expires) {
        if expires <= not_before {
            return Err(VcJwtError::InvalidTemporalClaim);
        }
    }

    let earliest_accepted_expiry = options.now_unix.saturating_sub(options.clock_skew_seconds);
    let latest_accepted_start = options
        .now_unix
        .checked_add(options.clock_skew_seconds)
        .ok_or(VcJwtError::InvalidVerificationTime)?;

    if expires.is_some_and(|expires| expires <= earliest_accepted_expiry) {
        return Err(VcJwtError::CredentialExpired);
    }
    if not_before.is_some_and(|not_before| not_before > latest_accepted_start) {
        return Err(VcJwtError::CredentialNotYetValid);
    }
    if issued_at.is_some_and(|issued_at| issued_at > latest_accepted_start) {
        return Err(VcJwtError::InvalidTemporalClaim);
    }

    Ok(())
}

fn numeric_date(value: Option<i64>) -> Result<Option<u64>, VcJwtError> {
    value
        .map(|seconds| u64::try_from(seconds).map_err(|_| VcJwtError::InvalidTemporalClaim))
        .transpose()
}
