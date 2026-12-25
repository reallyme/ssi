// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared value sets retain strict legacy JSON admission and the established binary fields.
#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use buffa::{Enumeration, Message};
use reallyme_ssi_proto::generated::legacy_did_validation::{
    DidValidationCode, DidValidationLocation, LegacyDidValidationIssue,
};
use reallyme_ssi_proto::generated::legacy_disclosure_policy::LegacyRequiredClaim;
use reallyme_ssi_proto::generated::legacy_revocation::{RevocationSource, SoftFailMode};
use reallyme_ssi_proto::generated::proto::identity::credential::v1::DisclosureMode;

fn assert_legacy_round_trips<E: Enumeration + 'static>(
    write: impl Fn(&E, &mut serde_json::Serializer<Vec<u8>>) -> Result<(), serde_json::Error>,
    read: impl Fn(
        &mut serde_json::Deserializer<serde_json::de::StrRead<'_>>,
    ) -> Result<E, serde_json::Error>,
) {
    let encode = |value: &E| {
        let mut serializer = serde_json::Serializer::new(Vec::new());
        write(value, &mut serializer).map(|()| String::from_utf8(serializer.into_inner()).unwrap())
    };
    let decode = |input: &str| {
        let mut parser = serde_json::Deserializer::from_str(input);
        let value = read(&mut parser)?;
        parser.end()?;
        Ok::<E, serde_json::Error>(value)
    };
    for value in E::values() {
        if value.to_i32() == 0 {
            assert!(encode(value).is_err());
            continue;
        }
        let json = encode(value).unwrap();
        assert_eq!(decode(&json).unwrap(), *value);
    }
    for json in [
        "null",
        "0",
        "-1",
        "[]",
        "{}",
        r#""unknown-sensitive-label""#,
    ] {
        let error = decode(json).err().unwrap();
        assert!(!error.to_string().contains("unknown-sensitive-label"));
    }
    let known = E::values()
        .iter()
        .find(|value| value.to_i32() != 0)
        .unwrap();
    let name = encode(known).unwrap();
    let malicious_value = format!("{{{name}:\"unknown-sensitive-label\"}}");
    let error = decode(&malicious_value).err().unwrap();
    assert!(!error.to_string().contains("unknown-sensitive-label"));
    let nested = format!("{{{name}:{}null{}}}", "[".repeat(256), "]".repeat(256));
    assert!(decode(&nested).is_err());
}

#[test]
fn every_schema_diagnostic_and_revocation_value_round_trips() {
    assert_legacy_round_trips::<DidValidationCode>(
        |value, serializer| value.serialize_legacy(serializer),
        |parser| DidValidationCode::deserialize_legacy(parser),
    );
    assert_legacy_round_trips::<DidValidationLocation>(
        |value, serializer| value.serialize_legacy(serializer),
        |parser| DidValidationLocation::deserialize_legacy(parser),
    );
    assert_legacy_round_trips::<SoftFailMode>(
        |value, serializer| value.serialize_legacy(serializer),
        |parser| SoftFailMode::deserialize_legacy(parser),
    );
    assert_legacy_round_trips::<RevocationSource>(
        |value, serializer| value.serialize_legacy(serializer),
        |parser| RevocationSource::deserialize_legacy(parser),
    );
}

#[test]
fn diagnostics_preserve_original_string_wire_tags_and_reject_unknown_labels() {
    let issue = LegacyDidValidationIssue::default()
        .with_code(
            DidValidationCode::IdentifierInvalid
                .legacy_json_name()
                .unwrap(),
        )
        .with_location(DidValidationLocation::Id.legacy_json_name().unwrap());
    let wire = issue.encode_to_vec();
    // Original field 1 is a string, not a new enum field or a retired tag.
    assert_eq!(wire.first(), Some(&0x0a));
    let decoded = LegacyDidValidationIssue::decode_from_slice(&wire).unwrap();
    assert_eq!(decoded.code, issue.code);
    assert_eq!(decoded.location, issue.location);
    for value in ["", "unspecified", "unknown-sensitive-label"] {
        let invalid = LegacyDidValidationIssue::default()
            .with_code(value)
            .with_location("id");
        assert!(serde_json::to_string(&invalid).is_err());
    }
    let original = b"\x0a\x12identifier_invalid\x12\x02id";
    let decoded = LegacyDidValidationIssue::decode_from_slice(original).unwrap();
    assert_eq!(
        serde_json::to_string(&decoded).unwrap(),
        r#"{"code":"identifier_invalid","location":"id","index":null}"#
    );
}

#[test]
fn legacy_algorithm_labels_bind_to_shared_canonical_identifiers() {
    use reallyme_ssi_proto::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel as Label;
    let mut count = 0;
    for value in Label::values() {
        if value.to_i32() == 0 {
            assert!(value.crypto_algorithm_identifier().is_none());
            continue;
        }
        let identifier = value.crypto_algorithm_identifier().unwrap();
        assert_eq!(
            Label::from_crypto_algorithm_identifier(&identifier),
            Some(*value)
        );
        count += 1;
    }
    assert_eq!(count, 9);
    use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::{
        __buffa::oneof::crypto_algorithm_identifier::Algorithm, SignatureAlgorithm,
    };
    let slh_signatures = [
        (
            Label::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_128S,
            SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S,
            1100,
        ),
        (
            Label::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_256S,
            SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S,
            1104,
        ),
    ];
    for (label, signature, wire_number) in slh_signatures {
        assert_eq!(signature.to_i32(), wire_number);
        assert_eq!(
            label.crypto_algorithm_identifier().unwrap().algorithm,
            Some(Algorithm::Signature(signature.into()))
        );
    }
}

#[test]
fn legacy_policies_use_the_canonical_disclosure_enum_with_original_labels() {
    let requirement = LegacyRequiredClaim::default()
        .with_mode(DisclosureMode::MemberOfSet.legacy_json_name().unwrap());
    let json = serde_json::to_value(&requirement).unwrap();
    assert_eq!(json.get("mode"), Some(&serde_json::json!("MemberOfSet")));
    let decoded: LegacyRequiredClaim = serde_json::from_value(json).unwrap();
    assert_eq!(decoded.mode.as_ref(), "MemberOfSet");
}

#[test]
fn closed_legacy_fields_keep_their_original_binary_identity() {
    use reallyme_ssi_proto::generated::legacy_disclosure_policy::LegacyVpPolicy;
    use reallyme_ssi_proto::generated::legacy_revocation::{
        LegacyCompositeRevocationPolicy, LegacyRevocationEvidenceMeta,
    };
    let policy = LegacyCompositeRevocationPolicy::default().with_soft_fail("Strict");
    assert_eq!(policy.encode_to_vec(), b"\x22\x06Strict");
    let evidence = LegacyRevocationEvidenceMeta::default().with_source("Ocsp");
    assert_eq!(evidence.encode_to_vec(), b"\x1a\x04Ocsp");
    let mut algorithms = LegacyVpPolicy::default();
    algorithms.allowed_issuer_algorithms.push("Ed25519".into());
    algorithms.allowed_holder_algorithms.push("P256".into());
    assert_eq!(algorithms.encode_to_vec(), b"\x0a\x07Ed25519\x12\x04P256");
    let requirement = LegacyRequiredClaim::default().with_mode("Reveal");
    assert_eq!(requirement.encode_to_vec(), b"\x12\x06Reveal");
}
