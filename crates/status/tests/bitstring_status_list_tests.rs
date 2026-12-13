// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! W3C Bitstring Status List verification through the local proof boundary.

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write;

use flate2::{write::GzEncoder, Compression};
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_credential_status::bitstring_status_list::{
    verify_bitstring_status_list, AuthenticatedBitstringStatusList, BitstringCredentialProofError,
    BitstringStatusInvalidReason as Reason, BitstringStatusListEntry, BitstringStatusListError,
    BitstringStatusListProofVerifier, BitstringStatusMessage, BitstringStatusPurpose,
    MAX_BITSTRING_CREDENTIAL_BYTES, MAX_BITSTRING_STATUS_BYTES, MIN_BITSTRING_STATUS_ENTRIES,
};
use reallyme_crypto::{core::Algorithm, dispatch::generate_keypair};
use reallyme_jose::jws::suites::es256::{sign_es256_jws, verify_es256_jws_and_decode_payload};
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

const LIST_URL: &str = "https://example.com/credentials/status/3";
const ISSUER: &str = "did:example:12345";
const EXAMPLE_3_LIST: &str =
    "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA";

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).expect("write fixture");
    encoder.finish().expect("finish fixture")
}

fn encoded(compressed: &[u8]) -> String {
    format!("u{}", bytes_to_base64url(compressed))
}

fn entry(url: &Url) -> BitstringStatusListEntry<'_> {
    BitstringStatusListEntry {
        list_url: url,
        purpose: "revocation",
        index: "0",
        status_size: None,
        messages: None,
    }
}

fn messages(count: u8) -> Vec<BitstringStatusMessage> {
    (0..count)
        .rev()
        .map(|status| BitstringStatusMessage {
            status,
            message: Zeroizing::new(format!("message {status}")),
        })
        .collect()
}

struct Projection<F>(F);

impl<F> BitstringStatusListProofVerifier for Projection<F>
where
    F: Fn() -> AuthenticatedBitstringStatusList,
{
    fn verify_status_list_credential(
        &self,
        _: &Url,
        _: &[u8],
    ) -> Result<AuthenticatedBitstringStatusList, BitstringCredentialProofError> {
        Ok((self.0)())
    }
}

fn list(encoded_list: &str) -> AuthenticatedBitstringStatusList {
    AuthenticatedBitstringStatusList {
        id: None,
        purposes: vec![Zeroizing::new(String::from("revocation"))],
        status_size: None,
        messages: None,
        encoded_list: Zeroizing::new(encoded_list.to_owned()),
    }
}

#[derive(Deserialize)]
struct FixtureCredential {
    id: Option<String>,
    #[serde(rename = "type")]
    types: Vec<String>,
    issuer: String,
    #[serde(rename = "credentialSubject")]
    subject: FixtureSubject,
}

#[derive(Deserialize)]
struct FixtureSubject {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "statusPurpose")]
    purpose: String,
    #[serde(rename = "encodedList")]
    encoded_list: String,
}

// This adapter exercises the signed-byte boundary with the existing JOSE
// verifier and fixture-specific trust anchors and credential fields.
struct PinnedIssuer<'a>(&'a [u8]);

impl BitstringStatusListProofVerifier for PinnedIssuer<'_> {
    fn verify_status_list_credential(
        &self,
        list_url: &Url,
        bytes: &[u8],
    ) -> Result<AuthenticatedBitstringStatusList, BitstringCredentialProofError> {
        use BitstringCredentialProofError::{MalformedCredential, UntrustedCredential};

        let compact = std::str::from_utf8(bytes).map_err(|_| UntrustedCredential)?;
        let payload = verify_es256_jws_and_decode_payload(compact, self.0)
            .map_err(|_| UntrustedCredential)?;
        let claims: FixtureCredential =
            serde_json::from_slice(&payload).map_err(|_| MalformedCredential)?;
        if claims.issuer != ISSUER || list_url.as_str() != LIST_URL {
            return Err(UntrustedCredential);
        }
        if !claims
            .types
            .iter()
            .any(|kind| kind == "VerifiableCredential")
            || !claims
                .types
                .iter()
                .any(|kind| kind == "BitstringStatusListCredential")
            || claims.subject.kind != "BitstringStatusList"
        {
            return Err(MalformedCredential);
        }
        Ok(AuthenticatedBitstringStatusList {
            id: claims.id.map(Zeroizing::new),
            purposes: vec![Zeroizing::new(claims.subject.purpose)],
            encoded_list: Zeroizing::new(claims.subject.encoded_list),
            status_size: None,
            messages: None,
        })
    }
}

#[test]
fn signed_w3c_list_authenticates_exact_payload_and_rejects_wrong_key_and_type() {
    let (public_key, private_key) = generate_keypair(Algorithm::P256).expect("fixture key");
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let body = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": LIST_URL,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": ISSUER,
        "credentialSubject": {
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": EXAMPLE_3_LIST,
        },
    });
    let token = sign_es256_jws(&private_key, &body.to_string()).expect("signed list");
    let verifier = PinnedIssuer(&public_key);
    let verified = verify_bitstring_status_list(&entry(&url), &url, token.as_bytes(), &verifier)
        .expect("signed W3C list");
    assert!(verified.valid());
    assert_eq!(verified.status(), 0);
    assert!(matches!(
        verified.purpose(),
        BitstringStatusPurpose::Revocation
    ));

    let (untrusted, _) = generate_keypair(Algorithm::P256).expect("untrusted fixture key");
    assert!(matches!(
        verify_bitstring_status_list(
            &entry(&url),
            &url,
            token.as_bytes(),
            &PinnedIssuer(&untrusted)
        ),
        Err(BitstringStatusListError::Credential(
            BitstringCredentialProofError::UntrustedCredential
        ))
    ));

    let mut wrong_type = body.clone();
    wrong_type["credentialSubject"]["type"] = serde_json::json!("OtherSubject");
    let other_token =
        sign_es256_jws(&private_key, &wrong_type.to_string()).expect("signed unrelated VC");
    assert!(matches!(
        verify_bitstring_status_list(&entry(&url), &url, other_token.as_bytes(), &verifier),
        Err(BitstringStatusListError::Credential(
            BitstringCredentialProofError::MalformedCredential
        ))
    ));

    let mut segments = token.split('.');
    let header = segments.next().expect("header");
    segments.next().expect("payload");
    let signature = segments.next().expect("signature");
    let tampered = format!(
        "{header}.{}.{signature}",
        bytes_to_base64url(wrong_type.to_string().as_bytes())
    );
    assert!(matches!(
        verify_bitstring_status_list(&entry(&url), &url, tampered.as_bytes(), &verifier),
        Err(BitstringStatusListError::Credential(
            BitstringCredentialProofError::UntrustedCredential
        ))
    ));
}

#[test]
fn checks_leftmost_bit_last_bit_and_range() {
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let mut bytes = vec![0; MIN_BITSTRING_STATUS_ENTRIES / 8];
    bytes[0] = 0x80;
    *bytes.last_mut().expect("nonempty fixture") = 0x01;
    let text = encoded(&gzip(&bytes));
    let verifier = Projection(|| list(&text));
    for (index, wanted) in [("000", 1), ("7", 0), ("131071", 1)] {
        let mut target = entry(&url);
        target.index = index;
        let result = verify_bitstring_status_list(&target, &url, b"valid proof", &verifier)
            .expect("valid index");
        assert_eq!(result.status(), wanted);
        assert_eq!(result.freshness(), None);
        assert_eq!(result.valid(), wanted == 0);
    }
    for index in ["131072", "18446744073709551616"] {
        let mut target = entry(&url);
        target.index = index;
        assert!(matches!(
            verify_bitstring_status_list(&target, &url, b"valid proof", &verifier),
            Err(BitstringStatusListError::Status(Reason::IndexOutOfRange))
        ));
    }
    for index in ["", "-1", "+1", "1e2", " 1", "١"] {
        let mut target = entry(&url);
        target.index = index;
        assert!(matches!(
            verify_bitstring_status_list(&target, &url, b"valid proof", &verifier),
            Err(BitstringStatusListError::Status(Reason::MalformedEntry))
        ));
    }
}

#[test]
fn multi_bit_value_crosses_byte_boundary_and_authenticates_message() {
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let mut bytes = vec![0; MIN_BITSTRING_STATUS_ENTRIES * 3 / 8];
    bytes[..2].copy_from_slice(&[0b0000_0010, 0b1000_0000]);
    let text = encoded(&gzip(&bytes));
    let entry_messages = messages(8);
    let mut target = entry(&url);
    target.index = "2";
    target.status_size = Some(3);
    target.purpose = "message";
    target.messages = Some(&entry_messages);
    let verifier = Projection(|| {
        let mut claims = list(&text);
        claims.status_size = Some(3);
        claims
            .purposes
            .push(Zeroizing::new(String::from("message")));
        claims.messages = Some(messages(8));
        claims
    });
    let result = verify_bitstring_status_list(&target, &url, b"valid proof", &verifier)
        .expect("cross-byte value");
    assert_eq!(result.status(), 5);
    assert!(!result.valid());
    assert!(matches!(result.purpose(), BitstringStatusPurpose::Message));
    assert_eq!(result.message(), Some("message 5"));

    let mut altered = messages(8);
    altered[2].message = Zeroizing::new(String::from("changed status meaning"));
    target.messages = Some(&altered);
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"valid proof", &verifier),
        Err(BitstringStatusListError::Status(Reason::MessageMismatch))
    ));
    let mut duplicate = messages(8);
    duplicate[1].status = duplicate[0].status;
    target.messages = Some(&duplicate);
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"valid proof", &verifier),
        Err(BitstringStatusListError::Status(Reason::MalformedMessages))
    ));
}

#[test]
#[allow(clippy::panic)]
fn rejects_wrong_reference_purpose_and_oversized_response() {
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let other = Url::parse("https://other.example/list").expect("other fixture URL");
    let target = entry(&url);
    let never_called = Projection(|| panic!("proof adapter must not receive this input"));
    assert!(matches!(
        verify_bitstring_status_list(&target, &other, b"proof", &never_called),
        Err(BitstringStatusListError::Status(Reason::ReferenceMismatch))
    ));
    let oversized = vec![0; MAX_BITSTRING_CREDENTIAL_BYTES + 1];
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, &oversized, &never_called),
        Err(BitstringStatusListError::Status(Reason::CredentialTooLarge))
    ));
    let wrong_reference = Projection(|| {
        let mut claims = list(EXAMPLE_3_LIST);
        claims.id = Some(Zeroizing::new(other.to_string()));
        claims
    });
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"valid proof", &wrong_reference),
        Err(BitstringStatusListError::Status(Reason::ReferenceMismatch))
    ));
    let wrong_purpose = Projection(|| {
        let mut claims = list(EXAMPLE_3_LIST);
        claims.purposes = vec![Zeroizing::new(String::from("suspension"))];
        claims
    });
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"valid proof", &wrong_purpose),
        Err(BitstringStatusListError::Status(Reason::PurposeMismatch))
    ));
}

#[test]
fn rejects_invalid_compression_short_list_and_expansion_over_limit() {
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let target = entry(&url);
    let compressed = base64url_to_bytes(&EXAMPLE_3_LIST[1..]).expect("example compression");
    let mut trailing = compressed.clone();
    trailing.push(0);
    let mut corrupt = compressed.clone();
    let checksum = corrupt.len() - 8;
    corrupt[checksum] ^= 0x80;
    for malformed in [
        String::from("mYWJj"),
        String::from("uWW=="),
        String::from("u"),
        encoded(b"not gzip"),
        encoded(&compressed[..compressed.len() - 1]),
        encoded(&trailing),
        encoded(&corrupt),
    ] {
        assert!(matches!(
            verify_bitstring_status_list(&target, &url, b"proof", &Projection(|| list(&malformed))),
            Err(BitstringStatusListError::Status(Reason::MalformedBitstring))
        ));
    }
    let short = encoded(&gzip(&[0; MIN_BITSTRING_STATUS_ENTRIES / 8 - 1]));
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"proof", &Projection(|| list(&short))),
        Err(BitstringStatusListError::Status(Reason::ListTooShort))
    ));
    let oversized = encoded(&gzip(&vec![0; MAX_BITSTRING_STATUS_BYTES + 1]));
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"proof", &Projection(|| list(&oversized))),
        Err(BitstringStatusListError::Status(Reason::BitstringTooLarge))
    ));
}

#[test]
fn handles_custom_purpose_and_multiple_gzip_members() {
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let mut target = entry(&url);
    target.purpose = "issuer-review";
    target.index = "65536";
    let half_bytes = MIN_BITSTRING_STATUS_ENTRIES / 16;
    let mut compressed = gzip(&vec![0; half_bytes]);
    let mut latter = vec![0; half_bytes];
    latter[0] = 0x80;
    compressed.extend(gzip(&latter));
    let text = encoded(&compressed);
    let verifier = Projection(|| {
        let mut claims = list(&text);
        claims
            .purposes
            .push(Zeroizing::new(String::from("issuer-review")));
        claims
    });
    let result = verify_bitstring_status_list(&target, &url, b"valid proof", &verifier)
        .expect("status from second member");
    assert_eq!(result.status(), 1);
    assert!(matches!(
        result.purpose(),
        BitstringStatusPurpose::Other("issuer-review")
    ));
    assert!(result.message().is_none());
}

#[test]
fn rejects_missing_message_table_and_inconsistent_size() {
    let url = Url::parse(LIST_URL).expect("fixture URL");
    let mut target = entry(&url);
    target.purpose = "message";
    let missing_messages = Projection(|| AuthenticatedBitstringStatusList {
        status_size: Some(1),
        purposes: vec![Zeroizing::new(String::from("message"))],
        ..list(EXAMPLE_3_LIST)
    });
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"proof", &missing_messages),
        Err(BitstringStatusListError::Status(Reason::MalformedMessages))
    ));
    let wrong_size = Projection(|| AuthenticatedBitstringStatusList {
        status_size: Some(2),
        purposes: vec![Zeroizing::new(String::from("message"))],
        messages: Some(messages(4)),
        ..list(EXAMPLE_3_LIST)
    });
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"proof", &wrong_size),
        Err(BitstringStatusListError::Status(Reason::SizeMismatch))
    ));
    target.status_size = Some(9);
    assert!(matches!(
        verify_bitstring_status_list(&target, &url, b"proof", &wrong_size),
        Err(BitstringStatusListError::Status(Reason::UnsupportedSize))
    ));
}
