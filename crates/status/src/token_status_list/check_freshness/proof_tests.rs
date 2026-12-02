// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    check_freshness, TokenStatusListClaims, TokenStatusListError, TokenStatusListFreshnessPolicy,
    TokenStatusListInvalidReason,
};
use crate::TokenStatusListPayload;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn token_freshness_enforces_exclusive_deadlines() {
    let now: u64 = kani::any();
    let policy = TokenStatusListFreshnessPolicy {
        max_age_secs: kani::any(),
    };
    let claims = TokenStatusListClaims {
        profile: Default::default(),
        sub: String::new(),
        iat: kani::any(),
        exp: kani::any(),
        ttl: kani::any(),
        status_list: TokenStatusListPayload {
            bits: 1,
            lst: String::new(),
            aggregation_uri: None,
        },
    };
    let outcome = check_freshness(&claims, now, policy);

    assert_eq!(
        outcome,
        freshness_spec(claims.iat, claims.exp, claims.ttl, now, policy)
    );
    kani::cover!(
        claims.exp.is_none() && claims.ttl.is_none() && now == claims.iat && outcome.is_ok()
    );
    kani::cover!(
        claims.exp == Some(now)
            && claims.iat < now
            && outcome == Err(TokenStatusListError::Expired)
    );
    kani::cover!(
        claims.exp.is_none()
            && now.checked_sub(claims.iat) == claims.ttl
            && claims
                .ttl
                .is_some_and(|ttl| ttl > 0 && ttl < policy.max_age_secs)
            && outcome == Err(TokenStatusListError::Expired),
        "a shorter issuer TTL remains an exclusive age limit without an expiration claim"
    );
    kani::cover!(
        claims.exp.is_none()
            && claims.iat == u64::MAX
            && now == u64::MAX
            && claims.ttl == Some(1)
            && policy.max_age_secs > 0
            && outcome
                == Err(TokenStatusListError::InvalidInput(
                    TokenStatusListInvalidReason::InvalidTimeClaims
                )),
        "an overflowing freshness deadline fails closed"
    );
}

fn freshness_spec(
    issued: u64,
    expiration: Option<u64>,
    ttl: Option<u64>,
    now: u64,
    policy: TokenStatusListFreshnessPolicy,
) -> Result<(), TokenStatusListError> {
    let Some(age) = now.checked_sub(issued) else {
        return Err(TokenStatusListError::NotYetValid);
    };
    if expiration.is_some_and(|expiration| now >= expiration) {
        return Err(TokenStatusListError::Expired);
    }
    // Compare elapsed age against each limit independently. The earlier of
    // the two deadlines must also be representable on the Unix time axis.
    let local_deadline = u128::from(issued).saturating_add(u128::from(policy.max_age_secs));
    let issuer_deadline = ttl.map(|limit| u128::from(issued).saturating_add(u128::from(limit)));
    if policy.max_age_secs == 0
        || (local_deadline > u128::from(u64::MAX)
            && issuer_deadline.is_none_or(|deadline| deadline > u128::from(u64::MAX)))
    {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidTimeClaims,
        ));
    }
    if age >= policy.max_age_secs || ttl.is_some_and(|limit| age >= limit) {
        return Err(TokenStatusListError::Expired);
    }
    Ok(())
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn zeroize_barrier_model_preserves_memory_erasure() {
    use zeroize::Zeroize;

    let mut bytes: [u8; 4] = kani::any();
    let contained_data = bytes.iter().any(|value| *value != 0);
    bytes.zeroize();
    assert_eq!(bytes, [0; 4]);
    kani::cover!(contained_data && bytes == [0; 4]);
}
