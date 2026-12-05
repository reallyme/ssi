// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::jwk::{AkpJwk, Jwk};
use serde_json::json;

use super::{validate_key_binding_confirmation, KeyBindingVerificationOptions};
use crate::SdJwtEnvelopeError;

#[test]
fn requires_the_issuer_signed_akp_algorithm_and_key_material() {
    for (algorithm, other_algorithm, length) in [
        ("ML-DSA-65", "ML-DSA-87", 1_952),
        ("ML-DSA-87", "ML-DSA-65", 2_592),
        ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f", 32),
    ] {
        let public = vec![0x39; length];
        let other_public = vec![0x37; length];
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
        let claims = json!({ "cnf": { "jwk": holder } });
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
    }
}
