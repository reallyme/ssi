// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential status configuration admission and verification tests.

#![cfg(all(feature = "proto", any(feature = "native", feature = "wasm")))]
#![allow(clippy::expect_used)]

use core::time::Duration;

use buffa::{EnumValue, Message};
use reallyme_credential_status::{
    build_token_status_list_payload, issue_token_status_list_jwt,
    validate_credential_status_configuration as validate, verify_configured_token_status_list_jwt,
    ConfiguredTokenStatusError, CredentialStatusConfigurationError as Error, StatusPurpose,
    TokenStatusBits, TokenStatusListClaims, TokenStatusListError, TokenStatusListInvalidReason,
    TokenStatusListProfile, TokenStatusValue,
};
use reallyme_crypto::{
    core::Algorithm,
    dispatch::generate_keypair,
    jwk::{ed25519_public_key_to_jwk, Jwk, JwkOptions},
};
use zeroize::Zeroizing;

use reallyme_ssi_proto::generated::proto::identity::{
    credential::v1::StatusPurpose as WirePurpose,
    status::v1::{
        CredentialStatusConfiguration as Configuration,
        CredentialStatusFreshnessDuration as WireDuration, CredentialStatusMethod as Method,
    },
};

const URI: &str = "https://issuer.example/status/list?key=one";
const IAT: u64 = 1_800_000_000;

fn age(seconds: i64, nanos: i32) -> WireDuration {
    WireDuration { seconds, nanos }
}

fn list_configuration() -> Configuration {
    Configuration::default()
        .with_method(Method::TokenStatusList)
        .with_configuration_id("credential-policy-1")
        .with_status_source_id("source-7")
        .with_list_id("list-23")
        .with_status_list_uri(URI)
        .with_status_list_index("0002")
        .with_purpose(WirePurpose::Suspension)
        .with_maximum_staleness(age(10, 500_000_000))
}

#[test]
fn protobuf_preserves_configuration_source_and_exact_list_selectors() {
    let original = list_configuration();
    let data = Zeroizing::new(original.encode_to_vec());
    let decoded =
        Configuration::decode(&mut data.as_slice()).expect("generated protobuf round trip");
    assert_eq!(decoded, original);
    let configuration = validate(&decoded).expect("bounded configuration");
    let list = configuration.list_reference().expect("list method");
    assert_eq!(configuration.configuration_id(), "credential-policy-1");
    assert_eq!(configuration.status_source_id(), Some("source-7"));
    assert_eq!(configuration.purpose(), Some(StatusPurpose::Suspension));
    assert_eq!(list.id(), "list-23");
    assert_eq!(list.uri().as_str(), URI);
    assert_eq!(list.index(), 2);
    assert_eq!(
        configuration.maximum_staleness(),
        Some(Duration::new(10, 500_000_000))
    );
    assert!(
        !format!("{decoded:?}").contains("credential-policy-1")
            && !format!("{decoded:?}").contains(URI)
    );
}

#[test]
fn configuration_and_source_identifiers_reject_empty_overlong_and_non_literal_values() {
    let overlong = "x".repeat(513);
    for invalid in ["", "source\n7", " source ", "x\u{2003}", overlong.as_str()] {
        assert_eq!(
            validate(&list_configuration().with_configuration_id(invalid)).err(),
            Some(Error::ConfigurationId)
        );
        assert_eq!(
            validate(&list_configuration().with_status_source_id(invalid)).err(),
            Some(Error::SourceId)
        );
        assert_eq!(
            validate(&list_configuration().with_list_id(invalid)).err(),
            Some(Error::ListId)
        );
    }
    let mut missing_source = list_configuration();
    missing_source.status_source_id = None;
    assert_eq!(validate(&missing_source).err(), Some(Error::SourceId));
    let mut missing_list = list_configuration();
    missing_list.list_id = None;
    assert_eq!(validate(&missing_list).err(), Some(Error::ListId));
}

#[test]
fn list_references_reject_relative_userinfo_and_unrepresentable_indices() {
    let overlong_uri = format!("https://issuer.example/{}", "x".repeat(4_096));
    for invalid in [
        "/relative",
        "https:///missing-host",
        "https:opaque",
        "https://user:password@issuer.example/a",
        &overlong_uri,
    ] {
        assert_eq!(
            validate(&list_configuration().with_status_list_uri(invalid)).err(),
            Some(Error::ListUri)
        );
    }
    let overlong_index = "0".repeat(129);
    for invalid in [
        "",
        "+2",
        "-2",
        " 2",
        "２",
        "18446744073709551616",
        &overlong_index,
    ] {
        assert_eq!(
            validate(&list_configuration().with_status_list_index(invalid)).err(),
            Some(Error::ListIndex)
        );
    }
    let mut missing_index = list_configuration();
    missing_index.status_list_index = None;
    assert_eq!(validate(&missing_index).err(), Some(Error::ListIndex));
}

#[test]
fn closed_status_methods_enforce_their_own_selectors_and_purposes() {
    for method in [Method::TokenStatusList, Method::BitstringStatusList] {
        let wire = list_configuration().with_method(method);
        let configuration = validate(&wire).expect("list-backed method");
        assert_eq!(configuration.method(), method);
        assert!(configuration.list_reference().is_some());
    }
    for method in [Method::Crl, Method::Ocsp, Method::IssuerEndpoint] {
        let wire = Configuration::default()
            .with_method(method)
            .with_configuration_id("policy")
            .with_status_source_id("source")
            .with_purpose(WirePurpose::Revocation)
            .with_maximum_staleness(age(1, 0));
        let configuration = validate(&wire).expect("online method");
        assert_eq!(configuration.method(), method);
        assert!(configuration.list_reference().is_none());
        assert_eq!(
            validate(&wire.with_list_id("wrong-method")).err(),
            Some(Error::ListId)
        );
    }
    for method in [Method::ShortLived, Method::None] {
        let wire = Configuration::default()
            .with_method(method)
            .with_configuration_id("policy");
        let configuration = validate(&wire).expect("offline method");
        assert_eq!(configuration.method(), method);
        assert_eq!(configuration.status_source_id(), None);
        assert_eq!(configuration.maximum_staleness(), None);
        assert_eq!(configuration.purpose(), None);
    }
    let unknown = list_configuration().with_method(EnumValue::from(91));
    let encoded = Zeroizing::new(unknown.encode_to_vec());
    let decoded = Configuration::decode(&mut encoded.as_slice())
        .expect("protobuf preserves the unknown numeric method for rejection");
    assert_eq!(validate(&decoded).err(), Some(Error::Method));
    assert_eq!(
        validate(&list_configuration().with_method(Method::Unspecified)).err(),
        Some(Error::Method)
    );
    assert_eq!(
        validate(&list_configuration().with_method(Method::Crl)).err(),
        Some(Error::Purpose)
    );
}

#[test]
fn maximum_staleness_must_be_present_positive_and_a_valid_wire_duration() {
    for duration in [
        age(0, 0),
        age(-1, 0),
        age(1, -1),
        age(1, 1_000_000_000),
        age(315_576_000_001, 0),
    ] {
        assert_eq!(
            validate(&list_configuration().with_maximum_staleness(duration)).err(),
            Some(Error::MaximumStaleness)
        );
    }
    let mut absent = list_configuration();
    absent.maximum_staleness = Default::default();
    assert_eq!(validate(&absent).err(), Some(Error::MaximumStaleness));
}

#[test]
fn configured_jwt_verification_uses_exact_uri_index_and_fractional_freshness() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture signing key pair");
    let jwk = Jwk::Okp(
        ed25519_public_key_to_jwk(
            &public_key,
            JwkOptions {
                alg: true,
                use_sig: true,
                use_enc: false,
                kid: None,
            },
        )
        .expect("fixture public key")
        .into(),
    );
    let claims = TokenStatusListClaims {
        profile: TokenStatusListProfile::IetfDraft21,
        sub: URI.to_owned(),
        iat: IAT,
        exp: Some(IAT + 300),
        ttl: Some(60),
        status_list: build_token_status_list_payload(&[0, 1, 2, 0], TokenStatusBits::Two, None)
            .expect("bounded status values"),
    };
    let jwt = issue_token_status_list_jwt(&claims, &jwk, &private_key).expect("status JWT signed");
    let verify = |wire: &Configuration, now| {
        let configuration = validate(wire).expect("well-formed fixture configuration");
        verify_configured_token_status_list_jwt(&configuration, &jwt, &jwk, &public_key, now)
    };
    assert_eq!(
        verify(&list_configuration(), IAT + 10),
        Ok(TokenStatusValue::Suspended)
    );
    assert_eq!(
        verify(&list_configuration().with_status_list_index("1"), IAT + 10),
        Ok(TokenStatusValue::Invalid)
    );
    assert_eq!(
        verify(&list_configuration().with_status_list_index("4"), IAT + 10),
        Err(ConfiguredTokenStatusError::Verification(
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidIndex)
        ))
    );
    assert_eq!(
        verify(
            &list_configuration().with_status_list_uri("https://issuer.example/status/list"),
            IAT + 10
        ),
        Err(ConfiguredTokenStatusError::Verification(
            TokenStatusListError::SubjectMismatch
        ))
    );
    assert_eq!(
        verify(
            &list_configuration().with_method(Method::BitstringStatusList),
            IAT + 10
        ),
        Err(ConfiguredTokenStatusError::Configuration(Error::Method))
    );
    assert_eq!(
        verify(&list_configuration(), IAT + 11),
        Err(ConfiguredTokenStatusError::Verification(
            TokenStatusListError::Expired
        ))
    );
}
