// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used, clippy::indexing_slicing)]

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::jwk::{ed25519_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_crypto::{core::Algorithm, dispatch::generate_keypair};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Value};

fn issuer() -> (Jwk, zeroize::Zeroizing<Vec<u8>>) {
    let (public, private) = generate_keypair(Algorithm::Ed25519).expect("test key");
    let jwk = ed25519_public_key_to_jwk(
        &public,
        JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: None,
        },
    )
    .expect("public JWK");
    (Jwk::Okp(jwk.into()), private)
}

fn claims() -> Value {
    json!({
        "iss": "https://issuer.example", "vct": "urn:example:credential",
        "alpha": 1, "beta": 2, "gamma": 3,
        "person": {"given_name": "Ada", "family_name": "Example", "country": "GB"},
        "address": {"street": "Example", "city": "Example", "country": "GB"},
        "roles": [{"alpha": 1, "beta": 2, "gamma": 3}]
    })
}

fn assert_sorted(value: &Value) -> usize {
    match value {
        Value::Object(members) => {
            let here = members.get("_sd").map_or(0, |digests| {
                let digests = digests.as_array().expect("digest array");
                assert!(digests.iter().all(Value::is_string));
                assert!(
                    digests
                        .windows(2)
                        .all(|pair| pair[0].as_str() < pair[1].as_str()),
                    "real disclosure digests must be sorted even without decoys"
                );
                usize::from(digests.len() >= 3)
            });
            here.checked_add(members.values().map(assert_sorted).sum::<usize>())
                .expect("bounded fixture count")
        }
        Value::Array(items) => items.iter().map(assert_sorted).sum(),
        _ => 0,
    }
}

fn payload(jwt: &str) -> Value {
    let encoded = jwt.split('.').nth(1).expect("payload segment");
    serde_json::from_slice(&base64url_to_bytes(encoded).expect("payload base64"))
        .expect("payload JSON")
}

fn disclosure_value(encoded: &str) -> Value {
    serde_json::from_slice(&base64url_to_bytes(encoded).expect("disclosure base64"))
        .expect("disclosure JSON")
}

use reallyme_sd_jwt::{
    issue_sd_jwt, DecoyPolicy, SdJwtDisclosureStrategy, SdJwtEnvelopeError, SdJwtIssuanceInput,
    SdJwtIssuancePolicy, SdJwtSaltSource,
};

struct Salts(u32);
impl SdJwtSaltSource for Salts {
    fn next_salt(&mut self) -> Result<String, SdJwtEnvelopeError> {
        self.0 = self.0.checked_add(1).expect("bounded test counter");
        let mut bytes = [0xa5; 16];
        bytes[12..].copy_from_slice(&self.0.to_be_bytes());
        Ok(bytes_to_base64url(&bytes))
    }
    fn next_decoy_digest(&mut self) -> Result<String, SdJwtEnvelopeError> {
        Err(SdJwtEnvelopeError::InvalidIssuanceInput)
    }
}

#[test]
fn zero_decoys_preserve_sorted_digest_arrays_at_every_disclosure_level() {
    let (jwk, private) = issuer();
    let issued = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: serde_json::from_value::<JsonValue>(claims()).expect("valid JSON fixture"),
            issuer_jwk: &jwk,
            issuer_private_key: &private,
            policy: SdJwtIssuancePolicy {
                disclosure_strategy: SdJwtDisclosureStrategy::AllLevels,
                decoys: DecoyPolicy::none(),
                ..SdJwtIssuancePolicy::default()
            },
        },
        &mut Salts(0),
    )
    .expect("issue");
    let count = assert_sorted(&payload(&issued.issuer_signed_jwt))
        + issued
            .disclosures
            .iter()
            .map(|encoded| assert_sorted(&disclosure_value(encoded)))
            .sum::<usize>();
    assert_eq!(
        count, 4,
        "root, two nested objects and an object inside an array"
    );
}
