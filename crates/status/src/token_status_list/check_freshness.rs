// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::model::{
    TokenStatusListClaims, TokenStatusListError, TokenStatusListFreshnessPolicy,
    TokenStatusListInvalidReason,
};

#[cfg(kani)]
mod proof_tests;

/// Enforce `iat`, `exp`, and the relying-party freshness ceiling.
///
/// A list is stale once `now >= iat + min(policy.max_age_secs, ttl)`.
pub(crate) fn check_freshness(
    claims: &TokenStatusListClaims,
    now_unix: u64,
    policy: TokenStatusListFreshnessPolicy,
) -> Result<(), TokenStatusListError> {
    evaluate(
        claims.iat,
        claims.exp,
        claims.ttl,
        now_unix,
        policy,
        TokenStatusListError::Expired,
    )
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) fn check_certificate_freshness(
    issued_at: u64,
    expires_at: u64,
    ttl: Option<u64>,
    now_unix: u64,
    policy: TokenStatusListFreshnessPolicy,
) -> Result<(), TokenStatusListError> {
    evaluate(
        issued_at,
        Some(expires_at),
        ttl,
        now_unix,
        policy,
        TokenStatusListError::Stale,
    )
}

fn evaluate(
    issued_at: u64,
    expiration: Option<u64>,
    ttl: Option<u64>,
    now_unix: u64,
    policy: TokenStatusListFreshnessPolicy,
    stale: TokenStatusListError,
) -> Result<(), TokenStatusListError> {
    if now_unix < issued_at {
        return Err(TokenStatusListError::NotYetValid);
    }
    if expiration.is_some_and(|expires| now_unix >= expires) {
        return Err(TokenStatusListError::Expired);
    }
    if policy.max_age_secs == 0 {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidTimeClaims,
        ));
    }
    let window = ttl.map_or(policy.max_age_secs, |ttl| ttl.min(policy.max_age_secs));
    let stale_at = issued_at
        .checked_add(window)
        .ok_or(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidTimeClaims,
        ))?;
    if now_unix >= stale_at {
        return Err(stale);
    }
    Ok(())
}
