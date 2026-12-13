// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    validate_binding_age, validate_binding_context, validate_confirmation_material,
    SdJwtEnvelopeError,
};

const INVALID: Result<(), SdJwtEnvelopeError> = Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(34)]
fn issuer_confirmation_binds_both_verification_key_representations() {
    let issuer_thumbprint: [u8; 32] = kani::any();
    let verifier_thumbprint: [u8; 32] = kani::any();
    let issuer_key: [u8; 32] = kani::any();
    let verifier_key: [u8; 32] = kani::any();
    let short_key: bool = kani::any();
    let Some(key_bytes) = verifier_key.get(..if short_key { 31 } else { 32 }) else {
        assert!(false, "both lengths fit the key fixture");
        return;
    };
    let result = validate_confirmation_material(
        &issuer_thumbprint,
        &verifier_thumbprint,
        &issuer_key,
        key_bytes,
    );

    let thumbprints_match = issuer_thumbprint == verifier_thumbprint;
    let keys_match = !short_key && issuer_key == verifier_key;
    assert_eq!(
        result,
        if thumbprints_match && keys_match {
            Ok(())
        } else {
            INVALID
        }
    );
    kani::cover!(result.is_ok());
    kani::cover!(thumbprints_match && !keys_match && result == INVALID);
    kani::cover!(!thumbprints_match && keys_match && result == INVALID);
    kani::cover!(short_key && issuer_key == verifier_key && thumbprints_match && result == INVALID);
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn holder_context_requires_both_authenticated_claims_to_match() {
    let sd_hash: Option<[u8; 2]> = kani::any();
    let nonce: Option<[u8; 2]> = kani::any();
    let expected_hash: [u8; 2] = kani::any();
    let expected_nonce: [u8; 2] = kani::any();
    let result = validate_binding_context(
        sd_hash.as_ref().map(<[u8; 2]>::as_slice),
        nonce.as_ref().map(<[u8; 2]>::as_slice),
        &expected_hash,
        &expected_nonce,
    );
    let hash_matches = sd_hash == Some(expected_hash);
    let nonce_matches = nonce == Some(expected_nonce);
    assert_eq!(
        result,
        if hash_matches && nonce_matches {
            Ok(())
        } else {
            INVALID
        }
    );
    kani::cover!(result.is_ok());
    kani::cover!(nonce_matches && sd_hash.is_none() && result == INVALID);
    kani::cover!(hash_matches && nonce.is_some() && !nonce_matches && result == INVALID);
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn holder_maximum_age_rejects_expired_or_overflowing_times() {
    let issued_at: u64 = kani::any();
    let now: u64 = kani::any();
    let max_age: u64 = kani::any();
    let result = validate_binding_age(issued_at, now, max_age);
    let deadline = u128::from(issued_at).saturating_add(u128::from(max_age));
    assert_eq!(
        result,
        if (u128::from(now)..=u128::from(u64::MAX)).contains(&deadline) {
            Ok(())
        } else {
            INVALID
        }
    );
    kani::cover!(deadline == u128::from(now) && result.is_ok());
    kani::cover!(deadline < u128::from(now) && result == INVALID);
    kani::cover!(deadline > u128::from(u64::MAX) && result == INVALID);
}
