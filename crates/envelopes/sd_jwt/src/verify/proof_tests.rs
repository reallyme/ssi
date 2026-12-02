// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{select_key_binding, SdJwtEnvelopeError};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn holder_binding_selection_requires_issuer_confirmation_and_complete_policy() {
    let issuer_bound: bool = kani::any();
    let verifier_requires_binding: bool = kani::any();
    let jwt: Option<u8> = kani::any();
    let policy: Option<u8> = kani::any();
    let selected = select_key_binding(issuer_bound, verifier_requires_binding, jwt, policy);

    match selected {
        Ok(Some((selected_jwt, selected_policy))) => {
            assert!(issuer_bound && verifier_requires_binding);
            assert_eq!(jwt, Some(selected_jwt));
            assert_eq!(policy, Some(selected_policy));
        }
        Ok(None) => {
            assert!(!issuer_bound && !verifier_requires_binding && jwt.is_none());
        }
        Err(error) => {
            assert_eq!(
                IdentityReason::from(error),
                IdentityReason::from(SdJwtEnvelopeError::InvalidKeyBindingJwt)
            );
            assert!(issuer_bound || verifier_requires_binding || jwt.is_some());
            assert!(
                !(issuer_bound && verifier_requires_binding && jwt.is_some() && policy.is_some())
            );
        }
    }
    kani::cover!(selected.is_ok_and(|binding| binding.is_some()));
    kani::cover!(selected == Ok(None) && policy.is_some());
    kani::cover!(issuer_bound && jwt.is_none() && selected.is_err());
    kani::cover!(!issuer_bound && jwt.is_some() && selected.is_err());
}
