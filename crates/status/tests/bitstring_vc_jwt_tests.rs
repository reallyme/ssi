// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed VCDM 2.0 status-list profile tests.

#![cfg(feature = "native")]
#![allow(clippy::expect_used)]

use std::io::Write;

use flate2::{write::GzEncoder, Compression};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_credential_status::bitstring_status_list::{
    verify_bitstring_status_list, verify_bitstring_vc_jwt_entry, BitstringCredentialProofError,
    BitstringStatusInvalidReason, BitstringStatusListError, BitstringVcJwtIssuer,
    BitstringVcJwtListVerifier, MIN_BITSTRING_STATUS_ENTRIES,
};
use reallyme_crypto::{
    core::Algorithm,
    dispatch::generate_keypair,
    jwk::{p256_public_key_to_jwk, Jwk, JwkOptions},
};
use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_ssi_proto::generated::{
    json::JsonValue,
    legacy_token_status::{
        BitstringVcJwtCredential, BitstringVcJwtListCredential, BitstringVcJwtListSubject,
        BitstringVcJwtStatusEntry,
    },
};
use serde::Serialize;
use serde_json::json;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
const CREDENTIAL_ISSUER: &str = "did:example:credential-issuer";
const STATUS_ISSUER: &str = "did:example:status-issuer";
const LIST_URL: &str = "https://status.example.test/list/1";
const FROM: &str = "2026-01-01T00:00:00Z";
const UNTIL: &str = "2026-02-01T00:00:00Z";
fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_768_435_200).expect("fixture time")
}

struct Key {
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
    jwk: Jwk,
}

impl Key {
    fn new() -> Self {
        let (public, private) = generate_keypair(Algorithm::P256).expect("fixture P-256 key");
        let jwk = Jwk::Ec(
            p256_public_key_to_jwk(
                &public,
                JwkOptions {
                    alg: true,
                    use_sig: true,
                    use_enc: false,
                    kid: None,
                },
            )
            .expect("public fixture JWK"),
        );
        Self {
            public,
            private,
            jwk,
        }
    }

    fn issuer(&self, issuer: &'static str) -> BitstringVcJwtIssuer<'_> {
        BitstringVcJwtIssuer {
            issuer,
            public_key_sec1: &self.public,
        }
    }

    fn sign(&self, payload: &impl Serialize) -> Zeroizing<String> {
        Zeroizing::new(
            encode_signed_jwt_with_header_options(
                payload,
                &self.jwk,
                &self.private,
                &JwtHeaderEncodeOptions::new(Some("vc+jwt".to_owned())),
            )
            .expect("sign fixture payload"),
        )
    }
}

fn entry_credential() -> BitstringVcJwtCredential {
    let mut credential = BitstringVcJwtCredential::default()
        .with_issuer(CREDENTIAL_ISSUER)
        .with_valid_from(FROM)
        .with_valid_until(UNTIL)
        .with_credential_subject(
            serde_json::from_value::<JsonValue>(json!({"id":"did:example:holder"}))
                .expect("valid JSON fixture"),
        )
        .with_credential_status(
            BitstringVcJwtStatusEntry::default()
                .with_entry_type("BitstringStatusListEntry")
                .with_status_purpose("revocation")
                .with_status_list_index("0")
                .with_status_list_credential(LIST_URL),
        );
    credential.context.push(VC_CONTEXT.into());
    credential.types.push("VerifiableCredential".into());
    credential
}

fn list_credential() -> BitstringVcJwtListCredential {
    let mut bits = Zeroizing::new(vec![0u8; MIN_BITSTRING_STATUS_ENTRIES / 8]);
    *bits.first_mut().expect("fixture bitstring") = 0x80;
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&bits).expect("compress fixture list");
    let mut compressed = gzip.finish().expect("finish fixture gzip");
    let encoded = format!("u{}", bytes_to_base64url(&compressed));
    compressed.zeroize();

    let mut credential = BitstringVcJwtListCredential::default()
        .with_id(LIST_URL)
        .with_issuer(STATUS_ISSUER)
        .with_valid_from(FROM)
        .with_valid_until(UNTIL)
        .with_credential_subject(
            BitstringVcJwtListSubject::default()
                .with_subject_type("BitstringStatusList")
                .with_status_purpose("revocation")
                .with_encoded_list(encoded),
        );
    credential.context.push(VC_CONTEXT.into());
    credential.types.push("VerifiableCredential".into());
    credential
        .types
        .push("BitstringStatusListCredential".into());
    credential
}

#[test]
fn authenticates_both_generated_credentials_and_reads_the_signed_index() {
    let entry_key = Key::new();
    let list_key = Key::new();
    let entry = verify_bitstring_vc_jwt_entry(
        entry_key.sign(&entry_credential()).as_bytes(),
        entry_key.issuer(CREDENTIAL_ISSUER),
        now(),
    )
    .expect("authenticated status entry");
    let entry = entry.as_entry().expect("borrow status entry");
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let verifier = BitstringVcJwtListVerifier {
        list_url: &url,
        issuer: list_key.issuer(STATUS_ISSUER),
        now: now(),
    };
    let token = list_key.sign(&list_credential());
    let result = verify_bitstring_status_list(&entry, &url, token.as_bytes(), &verifier)
        .expect("authenticated status list");
    assert_eq!(result.status(), 1);
    assert!(!result.valid());
    let freshness = result.freshness().expect("signed freshness");
    assert_eq!(
        freshness.valid_until,
        OffsetDateTime::parse(UNTIL, &Rfc3339).expect("fixture deadline")
    );
    assert_eq!(freshness.ttl_millis, None);
}

#[test]
fn signed_refresh_interval_cannot_extend_the_exclusive_deadline() {
    const DEADLINE: &str = "2026-01-15T00:00:00.125Z";

    let key = Key::new();
    let owner = verify_bitstring_vc_jwt_entry(
        key.sign(&entry_credential()).as_bytes(),
        key.issuer(CREDENTIAL_ISSUER),
        now(),
    )
    .expect("authenticated status entry");
    let entry = owner.as_entry().expect("borrow status entry");
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let deadline = OffsetDateTime::parse(DEADLINE, &Rfc3339).expect("fixture deadline");
    let before_deadline = deadline
        .checked_sub(Duration::NANOSECOND)
        .expect("valid test time");
    let verifier = BitstringVcJwtListVerifier {
        list_url: &url,
        issuer: key.issuer(STATUS_ISSUER),
        now: before_deadline,
    };
    for ttl in [0, 750, u64::MAX] {
        let mut claims = list_credential().with_valid_until(DEADLINE);
        claims
            .credential_subject
            .as_option_mut()
            .expect("fixture subject")
            .ttl = Some(ttl);
        let token = key.sign(&claims);
        let result = verify_bitstring_status_list(&entry, &url, token.as_bytes(), &verifier)
            .expect("list remains valid immediately before the deadline");
        let freshness = result.freshness().expect("signed freshness");
        assert_eq!(freshness.valid_until, deadline);
        assert_eq!(freshness.ttl_millis, Some(ttl));
        let at_deadline = BitstringVcJwtListVerifier {
            now: deadline,
            ..verifier
        };
        assert_eq!(
            verify_bitstring_status_list(&entry, &url, token.as_bytes(), &at_deadline).err(),
            Some(BitstringCredentialProofError::UntrustedCredential.into()),
        );
    }
}

#[test]
fn rejects_untrusted_list_issuer_expiry_purpose_and_conflicting_fields() {
    let key = Key::new();
    let other_key = Key::new();
    let entry = verify_bitstring_vc_jwt_entry(
        key.sign(&entry_credential()).as_bytes(),
        key.issuer(CREDENTIAL_ISSUER),
        now(),
    )
    .expect("authenticated status entry");
    let entry = entry.as_entry().expect("borrow status entry");
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let verifier = BitstringVcJwtListVerifier {
        list_url: &url,
        issuer: key.issuer(STATUS_ISSUER),
        now: now(),
    };
    let verify =
        |token: &str| verify_bitstring_status_list(&entry, &url, token.as_bytes(), &verifier).err();

    let actual = list_credential();
    let alternate_url = Url::parse("https://status.example.test/list/2").expect("alternate URL");
    let unauthorized_url = BitstringVcJwtListVerifier {
        list_url: &alternate_url,
        ..verifier
    };
    assert_eq!(
        verify_bitstring_status_list(
            &entry,
            &url,
            key.sign(&actual).as_bytes(),
            &unauthorized_url
        )
        .err(),
        Some(BitstringCredentialProofError::UntrustedCredential.into()),
    );
    assert!(matches!(
        verify(&other_key.sign(&actual)),
        Some(BitstringStatusListError::Credential(
            BitstringCredentialProofError::Upstream(_)
        ))
    ));
    for body in [
        list_credential().with_issuer("did:example:untrusted"),
        list_credential().with_valid_until("2026-01-15T00:00:00Z"),
        list_credential().with_valid_from("2026-01-16T00:00:00Z"),
        list_credential().with_id("https://status.example.test/list/2"),
    ] {
        assert_eq!(
            verify(&key.sign(&body)),
            Some(BitstringCredentialProofError::UntrustedCredential.into()),
        );
    }

    let mut wrong_purpose = list_credential();
    wrong_purpose
        .credential_subject
        .as_option_mut()
        .expect("fixture subject")
        .status_purpose = "suspension".into();
    assert_eq!(
        verify(&key.sign(&wrong_purpose)),
        Some(BitstringStatusInvalidReason::PurposeMismatch.into()),
    );

    let mut malformed = list_credential();
    malformed
        .credential_subject
        .as_option_mut()
        .expect("fixture subject")
        .status_size = Some(2);
    assert_eq!(
        verify(&key.sign(&malformed)),
        Some(BitstringCredentialProofError::MalformedCredential.into()),
    );
    for invalid_ttl in [
        json!(null),
        json!(-1),
        json!(1.25),
        json!("750"),
        json!(true),
        json!(1.0e20),
    ] {
        let mut body = serde_json::to_value(&actual).expect("generated list JSON");
        body.get_mut("credentialSubject")
            .and_then(serde_json::Value::as_object_mut)
            .expect("fixture subject")
            .insert("ttl".to_owned(), invalid_ttl);
        assert_eq!(
            verify(&key.sign(&body)),
            Some(BitstringCredentialProofError::MalformedCredential.into()),
        );
    }

    let mut conflict = serde_json::to_value(&actual).expect("generated list JSON");
    conflict
        .as_object_mut()
        .expect("object")
        .insert("iss".into(), json!("did:example:other"));
    assert_eq!(
        verify(&key.sign(&conflict)),
        Some(BitstringCredentialProofError::MalformedCredential.into()),
    );
}

#[test]
fn rejects_noncanonical_urls_and_conflicting_status_entry_shapes() {
    let key = Key::new();
    let verify = |body: &serde_json::Value| {
        verify_bitstring_vc_jwt_entry(
            key.sign(body).as_bytes(),
            key.issuer(CREDENTIAL_ISSUER),
            now(),
        )
        .err()
    };
    let mut input = serde_json::to_value(entry_credential()).expect("generated credential JSON");
    let status = input.get_mut("credentialStatus").expect("status member");
    status.as_object_mut().expect("status object").insert(
        "statusListCredential".into(),
        json!("https://STATUS.example.test/list/1"),
    );
    assert_eq!(
        verify(&input),
        Some(BitstringCredentialProofError::MalformedCredential)
    );

    let mut input = serde_json::to_value(entry_credential()).expect("generated credential JSON");
    let status = input.get_mut("credentialStatus").expect("status member");
    *status = json!([status.clone(), status.clone()]);
    assert_eq!(
        verify(&input),
        Some(BitstringCredentialProofError::MalformedCredential)
    );
}
