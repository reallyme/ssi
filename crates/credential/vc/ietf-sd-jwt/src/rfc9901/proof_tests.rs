// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    select_key_binding, validate_binding_context, validate_kb_jwt_time, IetfSdJwtVcError,
    MAX_KB_JWT_AGE_SECONDS, MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS,
};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn credential_holder_binding_requires_both_inputs_for_issuer_bound_tokens() {
    let issuer_bound: bool = kani::any();
    let jwt: Option<u8> = kani::any();
    let policy: Option<u8> = kani::any();
    let result = select_key_binding(issuer_bound, jwt, policy);
    let expected = if issuer_bound {
        jwt.zip(policy)
            .map(Some)
            .ok_or(IetfSdJwtVcError::MissingKeyBinding)
    } else if jwt.is_some() || policy.is_some() {
        Err(IetfSdJwtVcError::MissingKeyBinding)
    } else {
        Ok(None)
    };
    match (result.as_ref(), expected) {
        (Ok(actual), Ok(expected)) => assert_eq!(*actual, expected),
        (Err(IetfSdJwtVcError::MissingKeyBinding), Err(IetfSdJwtVcError::MissingKeyBinding)) => {}
        _ => assert!(
            false,
            "selection must produce the expected binding or typed rejection"
        ),
    }
    kani::cover!(matches!(result, Ok(Some(_))));
    kani::cover!(matches!(result, Ok(None)));
    kani::cover!(issuer_bound && jwt.is_none() && policy.is_none() && result.is_err());
    kani::cover!(!issuer_bound && jwt.is_some() && policy.is_some() && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn credential_holder_binding_requires_all_transaction_claims() {
    let actual: [[u8; 2]; 3] = kani::any();
    let expected: [[u8; 2]; 3] = kani::any();
    let result = validate_binding_context(
        actual.each_ref().map(<[u8; 2]>::as_slice),
        expected.each_ref().map(<[u8; 2]>::as_slice),
    );
    let [audience, nonce, sd_hash] = actual;
    let [expected_audience, expected_nonce, expected_sd_hash] = expected;
    let audience_matches = audience == expected_audience;
    let nonce_matches = nonce == expected_nonce;
    let hash_matches = sd_hash == expected_sd_hash;
    assert_eq!(
        result.is_ok(),
        audience_matches && nonce_matches && hash_matches
    );
    assert!(matches!(
        result,
        Ok(()) | Err(IetfSdJwtVcError::Verification)
    ));
    kani::cover!(result.is_ok());
    kani::cover!(!audience_matches && nonce_matches && hash_matches && result.is_err());
    kani::cover!(audience_matches && !nonce_matches && hash_matches && result.is_err());
    kani::cover!(audience_matches && nonce_matches && !hash_matches && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn credential_holder_binding_enforces_both_issuance_time_boundaries() {
    let issued: u64 = kani::any();
    let now: u64 = kani::any();
    let max_age: u64 = kani::any();
    let future_skew: u64 = kani::any();
    let result = validate_kb_jwt_time(issued, now, max_age, future_skew);
    let age_deadline = u128::from(issued).saturating_add(u128::from(max_age));
    let future_deadline = u128::from(now).saturating_add(u128::from(future_skew));
    let expected = now != 0
        && (1..=MAX_KB_JWT_AGE_SECONDS).contains(&max_age)
        && future_skew <= MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS
        && age_deadline.max(future_deadline) <= u128::from(u64::MAX)
        && now.saturating_sub(issued) <= max_age
        && issued.saturating_sub(now) <= future_skew;
    assert_eq!(result.is_ok(), expected);
    assert!(matches!(
        result,
        Ok(()) | Err(IetfSdJwtVcError::Verification)
    ));
    kani::cover!(age_deadline == u128::from(now) && result.is_ok());
    kani::cover!(future_deadline == u128::from(issued) && issued > now && result.is_ok());
    kani::cover!(max_age == 1 && future_skew == 0 && issued == u64::MAX && result.is_err());
    kani::cover!(max_age == 1 && future_skew == 1 && now == u64::MAX && result.is_err());
}
