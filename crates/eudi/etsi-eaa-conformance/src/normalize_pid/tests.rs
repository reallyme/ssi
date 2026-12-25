// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use buffa::Message;
use reallyme_codec::cbor::general::{encode, validate_exact, Limits, MapEntry, Profile, ValueRef};
use reallyme_mdoc::IssuerSignedItemBytes;
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{
    mdoc::{project_mdoc_pid, project_value},
    sd_jwt::project_sd_jwt_pid,
    Kind, NormalizedNaturalPersonPid, NormalizedPidAttribute, PidAttributeId as Id,
    PidAttributeSource as Source, PidValue,
};
use crate::{ConformanceError, EU_PID_SD_JWT_VCT};

const ITEM_RANDOM: [u8; 16] = [0x25; 16];

fn item(index: u64, name: &str, value: ValueRef<'_>) -> IssuerSignedItemBytes {
    let fields = [
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(index)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&ITEM_RANDOM)),
        MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
        MapEntry::new(ValueRef::Text("elementValue"), value),
    ];
    let bytes = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )
    .expect("encode test item");
    IssuerSignedItemBytes::new_tag24(bytes.as_bytes().to_vec())
}

fn claim(normalized: &NormalizedNaturalPersonPid, id: Id) -> &NormalizedPidAttribute {
    normalized
        .attributes
        .iter()
        .find(|attribute| attribute.identifier.as_known() == Some(id))
        .expect("test attribute")
}

#[test]
fn normalizes_rulebook_pid_aliases_across_sd_jwt_and_mdoc() {
    let sd_claims = json!({
        "vct": EU_PID_SD_JWT_VCT,
        "given_name": "Zoë",
        "birthdate": "2000-02-29",
        "place_of_birth": {"locality": "Delft", "country": "NL"},
        "nationalities": ["NL", "BE"],
        "address": {"locality": "Gent"},
        "birth_family_name": "Example",
        "date_of_expiry": "2030-08-01",
        "sex": 9,
    });
    let sd_jwt = project_sd_jwt_pid(
        &serde_json::from_value::<JsonValue>(sd_claims.clone()).expect("valid JSON fixture"),
        &serde_json::from_value::<JsonValue>(sd_claims.clone()).expect("valid JSON fixture"),
    )
    .expect("SD-JWT PID projection");
    let place = [
        MapEntry::new(ValueRef::Text("locality"), ValueRef::Text("Delft")),
        MapEntry::new(ValueRef::Text("country"), ValueRef::Text("NL")),
    ];
    let countries = [ValueRef::Text("NL"), ValueRef::Text("BE")];
    let mdoc = project_mdoc_pid(&[
        item(0, "resident_city", ValueRef::Text("Gent")),
        item(
            1,
            "birth_date",
            ValueRef::Tag(1004, &ValueRef::Text("2000-02-29")),
        ),
        item(2, "given_name", ValueRef::Text("Zoë")),
        item(3, "nationality", ValueRef::Array(&countries)),
        item(4, "place_of_birth", ValueRef::Map(&place)),
        item(5, "family_name_birth", ValueRef::Text("Example")),
        item(
            6,
            "expiry_date",
            ValueRef::Tag(1004, &ValueRef::Text("2030-08-01")),
        ),
        item(7, "sex", ValueRef::Unsigned(9)),
    ])
    .expect("mdoc PID projection");

    assert_ne!(sd_jwt.source_format, mdoc.source_format);
    assert_eq!(sd_jwt.attributes.len(), 8);
    assert_eq!(sd_jwt.attributes.len(), mdoc.attributes.len());
    for (left, right) in sd_jwt.attributes.iter().zip(mdoc.attributes.iter()) {
        assert_eq!(left.identifier, right.identifier);
        assert_eq!(left.value, right.value);
        assert_eq!(left.source.as_known(), Some(Source::SdJwtIssuerPayload));
        assert_eq!(
            right.source.as_known(),
            Some(Source::MdocIssuerSignedElement)
        );
    }
}

#[test]
fn normalizes_only_disclosed_pid_and_keeps_partial_source_and_time_precision() {
    let issuer = json!({
        "vct": EU_PID_SD_JWT_VCT,
        "place_of_birth": {"country": "NL", "_sd": ["city-digest"]},
        "nationalities": [{"...": "withheld-digest"}],
    });
    let presented = json!({
        "vct": EU_PID_SD_JWT_VCT,
        "place_of_birth": {"country": "NL", "locality": "Delft"},
        "nationalities": [],
        "family_name": "Example",
        "date_of_expiry": "2030-08-01",
    });
    let sd_jwt = project_sd_jwt_pid(
        &serde_json::from_value::<JsonValue>(issuer.clone()).expect("valid JSON fixture"),
        &serde_json::from_value::<JsonValue>(presented.clone()).expect("valid JSON fixture"),
    )
    .expect("partially disclosed PID");
    assert_eq!(
        claim(&sd_jwt, Id::BirthPlace).source.as_known(),
        Some(Source::SdJwtIssuerPayloadAndDisclosure)
    );
    assert_eq!(
        claim(&sd_jwt, Id::FamilyName).source.as_known(),
        Some(Source::SdJwtDisclosure)
    );
    assert!(sd_jwt
        .attributes
        .iter()
        .all(|entry| entry.identifier.as_known() != Some(Id::Nationality)));
    assert!(matches!(
        claim(&sd_jwt, Id::ExpiryDate).value.as_ref(),
        Some(PidValue::CalendarDate(_))
    ));

    let mdoc = project_mdoc_pid(&[item(
        0,
        "expiry_date",
        ValueRef::Tag(0, &ValueRef::Text("2030-08-01T09:00:00Z")),
    )])
    .expect("mdoc instant");
    assert!(matches!(
        claim(&mdoc, Id::ExpiryDate).value.as_ref(),
        Some(PidValue::UtcInstant(_))
    ));
}

#[test]
fn rejects_invalid_pid_formats_date_encodings_and_duplicate_elements() {
    let different_type = json!({"vct": "urn:example:other"});
    assert_eq!(
        project_sd_jwt_pid(
            &serde_json::from_value::<JsonValue>(different_type.clone())
                .expect("valid JSON fixture"),
            &serde_json::from_value::<JsonValue>(different_type.clone())
                .expect("valid JSON fixture")
        ),
        Err(ConformanceError::InvalidSdJwtProfile)
    );
    for claims in [
        json!({"vct": EU_PID_SD_JWT_VCT,"birthdate":"2001-02-29"}),
        json!({"vct": EU_PID_SD_JWT_VCT,"nationalities":["NL","NL"]}),
        json!({"vct": EU_PID_SD_JWT_VCT,"address":null}),
        json!({"vct": EU_PID_SD_JWT_VCT,"place_of_birth":{}}),
        json!({"vct": EU_PID_SD_JWT_VCT,"sex":7}),
    ] {
        assert_eq!(
            project_sd_jwt_pid(
                &serde_json::from_value::<JsonValue>(claims.clone()).expect("valid JSON fixture"),
                &serde_json::from_value::<JsonValue>(claims.clone()).expect("valid JSON fixture")
            ),
            Err(ConformanceError::InvalidPidClaimEncoding)
        );
    }

    let duplicate = [
        item(0, "given_name", ValueRef::Text("One")),
        item(1, "given_name", ValueRef::Text("Two")),
    ];
    assert_eq!(
        project_mdoc_pid(&duplicate),
        Err(ConformanceError::InvalidPidClaimEncoding)
    );
    for value in [
        ValueRef::Text("2030-08-01"),
        ValueRef::Tag(0, &ValueRef::Text("2030-08-01T09:00:00+00:00")),
        ValueRef::Tag(0, &ValueRef::Text("2030-08-01T09:00:00.1Z")),
    ] {
        let wire = encode(&value, Profile::preferred(), Limits::default())
            .expect("invalid PID test value encodes");
        let atom = validate_exact(wire.as_bytes(), Profile::preferred(), Limits::default())
            .expect("valid CBOR with an invalid PID value");
        assert_eq!(
            project_value(Kind::AdministrativeDate, &atom),
            Err(ConformanceError::InvalidPidClaimEncoding)
        );
    }
}

#[test]
fn normalized_pid_round_trips_binary_and_protojson_without_exposing_debug_values() {
    let source: Value = json!({"vct": EU_PID_SD_JWT_VCT,"family_name":"A private surname","picture":"","date_of_issuance":"2015-07-01"});
    let definition = project_sd_jwt_pid(
        &serde_json::from_value::<JsonValue>(source.clone()).expect("valid JSON fixture"),
        &serde_json::from_value::<JsonValue>(source.clone()).expect("valid JSON fixture"),
    )
    .expect("normalized credential");
    let wire = Zeroizing::new(
        definition
            .try_encode_to_vec()
            .expect("generated PID binary"),
    );
    assert_eq!(
        NormalizedNaturalPersonPid::decode_from_slice(&wire),
        Ok(definition.clone())
    );
    let json = Zeroizing::new(serde_json::to_vec(&definition).expect("generated PID JSON"));
    let projected: NormalizedNaturalPersonPid =
        serde_json::from_slice(&json).expect("normalized PID ProtoJSON round trip");
    assert_eq!(projected, definition);
    assert!(!format!("{definition:?}").contains("A private surname"));
}

#[test]
fn normalizes_pid_from_authenticated_mdoc_and_sd_jwt_receipts() {
    use reallyme_cose::{
        cose_key_from_signature_public_bytes, cose_key_to_vec, CoseSignatureAlgorithm,
    };
    use reallyme_crypto::{
        dispatch::derive_keypair,
        jwk::{ed25519_public_key_to_jwk, Jwk, JwkOptions},
        Algorithm,
    };
    use reallyme_mdoc::{
        issue_mdoc, verify_mdoc, CoseIssuerAuthSigner, MdocElement, MdocIssueConfig, ValidityInfo,
    };
    use reallyme_sd_jwt::{
        issue_sd_jwt, verify_sd_jwt, SdJwtIssuanceInput, SdJwtIssuancePolicy,
        SdJwtVerificationOptions, SecureRandomSaltSource,
    };

    use super::{normalize_mdoc_pid, normalize_sd_jwt_pid};
    use crate::EU_PID_MDOC_TYPE;

    const NOW: u64 = 1_767_225_600;
    const MANDATORY_NAME: &str = "Public example";
    let root_seed = Zeroizing::new([0x39; 32]);
    let (issuer_key, issuer_secret) =
        derive_keypair(Algorithm::P256, &*root_seed).expect("fixture issuer key");
    let holder_seed = Zeroizing::new([0x61; 32]);
    let (device_public, _) =
        derive_keypair(Algorithm::P256, &*holder_seed).expect("fixture holder key");
    let device_key =
        cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &device_public)
            .expect("COSE key");
    let config = MdocIssueConfig::new(
        EU_PID_MDOC_TYPE,
        ValidityInfo {
            signed: NOW,
            valid_from: NOW,
            valid_until: NOW.saturating_add(60),
            expected_update: None,
        },
        cose_key_to_vec(&device_key)
            .expect("encoded public device key")
            .to_vec(),
    );
    let cbor = encode(
        &ValueRef::Text(MANDATORY_NAME),
        Profile::preferred(),
        Limits::default(),
    )
    .expect("test CBOR element");
    let output = issue_mdoc(
        &config,
        &[
            MdocElement {
                namespace: EU_PID_MDOC_TYPE.into(),
                element_identifier: "given_name".into(),
                element_value_cbor: cbor.as_bytes().to_vec(),
                random: Vec::new(),
            },
            MdocElement {
                namespace: "org.example.domestic".into(),
                element_identifier: "family_name".into(),
                element_value_cbor: cbor.as_bytes().to_vec(),
                random: Vec::new(),
            },
        ],
        &CoseIssuerAuthSigner {
            alg: Algorithm::P256,
            private_key: &issuer_secret,
            kid: None,
        },
    )
    .expect("issue mdoc fixture");
    let verified = verify_mdoc(
        &output.document,
        |algorithm, _| (algorithm == Algorithm::P256).then(|| issuer_key.clone()),
        NOW,
    )
    .expect("verify signed PID mdoc");
    let mdoc = normalize_mdoc_pid(&verified).expect("normalize verified PID mdoc");
    assert_eq!(mdoc.attributes.len(), 1);

    let (issuer_key, issuer_secret) =
        derive_keypair(Algorithm::Ed25519, &*root_seed).expect("fixture SD-JWT issuer key");
    let jwk = Jwk::Okp(
        ed25519_public_key_to_jwk(
            &issuer_key,
            JwkOptions {
                alg: true,
                kid: None,
                ..JwkOptions::default()
            },
        )
        .expect("public issuer JWK")
        .into(),
    );
    let issued = issue_sd_jwt(SdJwtIssuanceInput {
        claims: serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(json!({"iss":"https://issuer.example", "vct": EU_PID_SD_JWT_VCT, "given_name": MANDATORY_NAME})).expect("valid JSON fixture"),
        issuer_jwk: &jwk,
        issuer_private_key: &issuer_secret,
        policy: SdJwtIssuancePolicy::default(),
    }, &mut SecureRandomSaltSource::new()).expect("issue fixture PID SD-JWT");
    let verified = verify_sd_jwt(
        &issued.compact,
        &jwk,
        &issuer_key,
        &SdJwtVerificationOptions::new(NOW),
    )
    .expect("verify fixture PID SD-JWT");
    let sd_jwt = normalize_sd_jwt_pid(&verified).expect("normalize verified PID SD-JWT");
    let given = claim(&sd_jwt, Id::GivenName);
    assert_eq!(given.source.as_known(), Some(Source::SdJwtDisclosure));
    assert_eq!(given.value, claim(&mdoc, Id::GivenName).value);
}

#[test]
fn preserves_omitted_birth_year_and_formatted_address_line_breaks() {
    let sd_claims = json!({"vct": EU_PID_SD_JWT_VCT, "birthdate":"0000-02-29", "address":{"formatted":"18 Example Road\r\nDelft"}});
    let pid = project_sd_jwt_pid(
        &serde_json::from_value::<JsonValue>(sd_claims.clone()).expect("valid JSON fixture"),
        &serde_json::from_value::<JsonValue>(sd_claims.clone()).expect("valid JSON fixture"),
    )
    .expect("partial birth date and multi-line address");
    assert!(
        matches!(claim(&pid, Id::BirthDate).value.as_ref(), Some(PidValue::BirthMonthDay(value)) if value.month == 2 && value.day == 29)
    );
    assert!(
        matches!(claim(&pid, Id::ResidentAddress).value.as_ref(), Some(PidValue::Text(value)) if value.as_str() == "18 Example Road\r\nDelft")
    );
}
