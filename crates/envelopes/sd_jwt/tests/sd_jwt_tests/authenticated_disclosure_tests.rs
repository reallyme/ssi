// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_sd_jwt::{
    build_key_binding_jwt, create_array_element_disclosure, create_object_property_disclosure,
    digest_disclosure, serialize_sd_jwt_kb_compact, verify_sd_jwt, Disclosure,
    KeyBindingJwtBuildOptions, KeyBindingVerificationOptions, SdJwtDisclosurePathComponent,
    SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtVerificationOptions, VerifiedSdJwt,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde_json::{json, Value};

use super::{gen_ed25519, TestKey, VERIFY_NOW_UNIX};

const SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
const AUDIENCE: &str = "https://verifier.example";
const NONCE: &str = "presentation-nonce";

fn digest(value: &Disclosure) -> String {
    digest_disclosure(value.encoded(), SdJwtHashAlgorithm::Sha256).expect("disclosure digest")
}

fn sign_issuer(issuer: &TestKey, holder: &TestKey, claims: Value) -> String {
    let mut claims = claims;
    let object = claims.as_object_mut().expect("issuer claims object");
    object.insert("cnf".to_owned(), json!({"jwk": holder.jwk}));
    object.insert("vct".to_owned(), json!("urn:example:disclosure-paths"));
    encode_signed_jwt_with_header_options(
        &claims,
        &issuer.jwk,
        &issuer.private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("sign issuer JWT")
}

fn verify_presentation(
    issuer: &TestKey,
    holder: &TestKey,
    jwt: &str,
    disclosures: &[&Disclosure],
    nonce: &str,
) -> Result<VerifiedSdJwt, SdJwtEnvelopeError> {
    let disclosures: Vec<_> = disclosures
        .iter()
        .map(|disclosure| disclosure.encoded().to_owned())
        .collect();
    let key_binding = build_key_binding_jwt(
        jwt,
        &disclosures,
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder.jwk,
            holder_private_key: &holder.private,
            audience: AUDIENCE,
            nonce,
            issued_at_unix: VERIFY_NOW_UNIX,
        },
    )?;
    let compact = serialize_sd_jwt_kb_compact(jwt, &disclosures, &key_binding)?;
    verify_sd_jwt(
        &compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions {
            require_key_binding: true,
            key_binding: Some(KeyBindingVerificationOptions {
                holder_jwk: &holder.jwk,
                holder_public_key: &holder.public,
                expected_audience: AUDIENCE,
                expected_nonce: NONCE,
                now_unix: VERIFY_NOW_UNIX,
                max_future_iat_skew_seconds: 60,
                max_iat_age_seconds: 300,
            }),
            ..SdJwtVerificationOptions::new(VERIFY_NOW_UNIX)
        },
    )
}

fn at_path(verified: &VerifiedSdJwt, path: &[SdJwtDisclosurePathComponent<'_>]) -> Option<Value> {
    verified
        .authenticated_disclosures()
        .find(|entry| entry.path().eq(path.iter().copied()))
        .map(|entry| entry.value().to_json_value())
}

#[test]
fn authenticated_disclosures_retain_exact_paths_and_typed_reconstructed_values() {
    use SdJwtDisclosurePathComponent::{Index, Name};

    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let leaf = create_object_property_disclosure(
        SALT,
        "0",
        LegacyJsonValue::from_json_value(&json!(null)),
    )
    .expect("leaf");
    let other = create_object_property_disclosure(
        SALT,
        "0",
        LegacyJsonValue::from_json_value(&json!(u64::MAX)),
    )
    .expect("other leaf");
    let hidden =
        create_array_element_disclosure(SALT, LegacyJsonValue::from_json_value(&json!("hidden")))
            .expect("hidden item");
    let slot = create_array_element_disclosure(
        SALT,
        LegacyJsonValue::from_json_value(
            &json!({"_sd": [digest(&leaf)], "values": [true, i64::MIN, 1.25, "2"]}),
        ),
    )
    .expect("disclosed item");
    let parent = create_object_property_disclosure(
        SALT,
        "items/~",
        LegacyJsonValue::from_json_value(
            &json!([{"...": digest(&hidden)}, {"0": false}, {"...": digest(&slot)}]),
        ),
    )
    .expect("disclosed container");
    let jwt = sign_issuer(
        &issuer,
        &holder,
        json!({"_sd": [digest(&parent)], "0": "clear", "other": {"_sd": [digest(&other)]}}),
    );

    let verified = verify_presentation(
        &issuer,
        &holder,
        &jwt,
        &[&leaf, &other, &slot, &parent],
        NONCE,
    )
    .expect("valid presentation with child disclosures first");
    let reconstructed_slot = json!({"0": null, "values": [true, i64::MIN, 1.25, "2"]});
    assert_eq!(verified.authenticated_disclosures().count(), 4);
    assert_eq!(
        at_path(&verified, &[Name("items/~")]),
        Some(json!([{"0": false}, reconstructed_slot]))
    );
    assert_eq!(
        at_path(&verified, &[Name("items/~"), Index(1)]),
        Some(reconstructed_slot)
    );
    assert_eq!(
        at_path(&verified, &[Name("items/~"), Index(1), Name("0")]),
        Some(Value::Null)
    );
    assert_eq!(
        at_path(&verified, &[Name("other"), Name("0")]),
        Some(json!(u64::MAX))
    );
    assert_eq!(at_path(&verified, &[Name("0")]), None);
    assert_eq!(at_path(&verified, &[Name("items/~"), Index(0)]), None);
    assert_eq!(at_path(&verified, &[Name("items/~"), Name("1")]), None);
    assert_eq!(
        at_path(&verified, &[Name("items/~"), Index(1), Name("values")]),
        None
    );
    assert_eq!(at_path(&verified, &[Name("items/~"), Index(2)]), None);
}

#[test]
fn authenticated_disclosure_projection_is_gated_by_the_parent_digest_and_holder_proof() {
    use SdJwtDisclosurePathComponent::Name;

    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let child = create_object_property_disclosure(
        SALT,
        "nested",
        LegacyJsonValue::from_json_value(&json!("valid")),
    )
    .expect("child");
    let parent = create_object_property_disclosure(
        SALT,
        "parent",
        LegacyJsonValue::from_json_value(&json!({"_sd": [digest(&child)], "visible": 42})),
    )
    .expect("parent");
    let jwt = sign_issuer(&issuer, &holder, json!({"_sd": [digest(&parent)]}));

    let absent = verify_presentation(&issuer, &holder, &jwt, &[], NONCE)
        .expect("an absent disclosure is permitted");
    assert_eq!(absent.authenticated_disclosures().count(), 0);
    let incomplete = verify_presentation(&issuer, &holder, &jwt, &[&parent], NONCE)
        .expect("the parent can be disclosed without its child");
    assert_eq!(incomplete.authenticated_disclosures().count(), 1);
    assert_eq!(
        at_path(&incomplete, &[Name("parent")]),
        Some(json!({"visible": 42}))
    );
    assert_eq!(
        at_path(&incomplete, &[Name("parent"), Name("nested")]),
        None
    );

    let tampered = create_object_property_disclosure(
        SALT,
        "nested",
        LegacyJsonValue::from_json_value(&json!("altered")),
    )
    .expect("substitute");
    for disclosures in [vec![&child], vec![&parent, &tampered]] {
        assert!(matches!(
            verify_presentation(&issuer, &holder, &jwt, &disclosures, NONCE),
            Err(SdJwtEnvelopeError::UnmatchedDisclosure)
        ));
    }
    assert!(matches!(
        verify_presentation(&issuer, &holder, &jwt, &[&parent, &child], "wrong"),
        Err(SdJwtEnvelopeError::InvalidKeyBindingJwt)
    ));
}
