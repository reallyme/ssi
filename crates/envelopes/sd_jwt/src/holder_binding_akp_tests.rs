// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::jwk::{AkpJwk, Jwk};
use serde_json::json;

use super::{validate_key_binding_confirmation, KeyBindingVerificationOptions};
use crate::SdJwtEnvelopeError;

#[test]
fn requires_the_issuer_signed_akp_algorithm_and_key_material() -> serde_json::Result<()> {
    check_binding::<1952>("ML-DSA-65", "ML-DSA-87")?;
    check_binding::<2592>("ML-DSA-87", "ML-DSA-65")?;
    check_binding::<32>("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f")?;
    Ok(())
}

fn check_binding<const N: usize>(algorithm: &str, other_algorithm: &str) -> serde_json::Result<()> {
    let public = [0x39; N];
    let other_public = [0x37; N];
    let key = |algorithm: &str, public: &[u8]| {
        Jwk::Akp(AkpJwk {
            alg: algorithm.to_owned(),
            kty: "AKP".to_owned(),
            public_key: bytes_to_base64url(public),
            use_: None,
            kid: None,
        })
    };
    let holder = key(algorithm, &public);
    let claims = serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
        json!({ "cnf": { "jwk": holder } }),
    )?;
    let verify = |jwk, public| {
        validate_key_binding_confirmation(
            &claims,
            &KeyBindingVerificationOptions {
                holder_jwk: jwk,
                holder_public_key: public,
                expected_audience: "https://verifier.example",
                expected_nonce: "binding-test",
                now_unix: 1,
                max_future_iat_skew_seconds: 0,
                max_iat_age_seconds: 300,
            },
        )
    };
    let wrong_alg = key(other_algorithm, &public);
    let wrong_key = key(algorithm, &other_public);
    assert!(verify(&holder, &public).is_ok());
    for error in [
        verify(&wrong_alg, &public),
        verify(&wrong_key, &public),
        verify(&holder, &other_public),
    ] {
        assert!(matches!(
            error,
            Err(SdJwtEnvelopeError::InvalidKeyBindingJwt)
        ));
    }
    Ok(())
}
