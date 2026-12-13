// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authored claim validation and generated wire compatibility.

// Wipe-on-drop generated owners are populated in place.
#![allow(clippy::expect_used, clippy::field_reassign_with_default)]

use buffa::{EnumValue, Message};
use reallyme_credential_claims::{
    find_authored_claim_display, validate_authored_claim_definition, ClaimsError,
    ClaimsInvalidReason as Reason, MAX_CLAIM_ID_BYTES, MAX_CLAIM_PATH_DEPTH,
    MAX_CLAIM_PATH_SEGMENT_BYTES,
};
use reallyme_ssi_proto::generated::proto::{
    identity::credential::{
        authored::v1::{
            credential_format_mapping::Target, json_claim_selector::Selector,
            AuthoredClaimDefinition, ClaimDisplayMetadata, ClaimSensitivity,
            CredentialFormatMapping, JsonClaimLocation, JsonClaimSelector, MdocClaimLocation,
        },
        v1::ClaimType,
    },
    reallyme::identity_core::v1::IdentityCoreErrorReason,
};
use zeroize::Zeroizing;

const LOCALE_LABEL: &str = "Label er mwyn profi";
const PROFILE: &str = "urn:example:credential:1";

fn base_definition() -> AuthoredClaimDefinition {
    let mut definition = AuthoredClaimDefinition::default();
    definition.identifier = "age_equal_or_over/~218".to_owned().into();
    definition.namespace = "urn:example:claims".to_owned().into();
    definition.value_type = ClaimType::CLAIM_TYPE_BOOLEAN.into();
    definition.sensitivity = ClaimSensitivity::CLAIM_SENSITIVITY_LOW.into();
    definition
}

fn display(locale: &str) -> ClaimDisplayMetadata {
    let mut entry = ClaimDisplayMetadata::default();
    entry.locale = locale.to_owned().into();
    entry.label = LOCALE_LABEL.to_owned().into();
    entry
}

fn selector(value: Selector) -> JsonClaimSelector {
    let mut segment = JsonClaimSelector::default();
    segment.selector = Some(value);
    segment
}

fn member(name: &str) -> JsonClaimSelector {
    selector(Selector::Member(name.to_owned().into()))
}

fn json_location(segments: Vec<JsonClaimSelector>) -> Box<JsonClaimLocation> {
    let mut location = Box::<JsonClaimLocation>::default();
    location.segments = segments.into();
    location
}

fn mdoc_location(element: &str) -> Box<MdocClaimLocation> {
    let mut location = Box::<MdocClaimLocation>::default();
    location.namespace = "org.iso.18013.5.1".to_owned().into();
    location.element_identifier = element.to_owned().into();
    location
}

fn mapping(target: Target) -> CredentialFormatMapping {
    let mut mapping = CredentialFormatMapping::default();
    mapping.profile_id = PROFILE.to_owned().into();
    mapping.target = Some(target);
    mapping
}

fn assert_invalid(definition: &AuthoredClaimDefinition, reason: Reason) {
    assert_eq!(
        validate_authored_claim_definition(definition),
        Err(ClaimsError::InvalidInput(reason)),
    );
}

#[test]
fn authored_claim_round_trips_all_metadata_with_generated_binary_and_protojson() {
    let mut localized = display("en-GB");
    localized.description = Some(
        "Does the credential record an age of at least 18?"
            .to_owned()
            .into(),
    );
    let mut definition = base_definition();
    definition.display_metadata = vec![display("en"), localized, display("cy-GB")].into();
    definition.credential_format_mappings = vec![
        mapping(Target::SdJwtVc(json_location(vec![
            member("age_equal_or_over"),
            member("18"),
        ]))),
        mapping(Target::JwtVcJson(json_location(vec![
            member("vc"),
            member("credentialSubject"),
            member("age/equal~or~over"),
        ]))),
        mapping(Target::JwtVcJsonLd(json_location(vec![member(
            "urn:example:adult",
        )]))),
        mapping(Target::LdpVc(json_location(vec![
            member("credentialSubject"),
            selector(Selector::ArrayIndex(0)),
            member(""),
        ]))),
        mapping(Target::MsoMdoc(mdoc_location("age_over_18"))),
    ]
    .into();
    assert_eq!(validate_authored_claim_definition(&definition), Ok(()));

    let wire = Zeroizing::new(definition.try_encode_to_vec().expect("definition encodes"));
    let binary = AuthoredClaimDefinition::decode_from_slice(&wire).expect("definition decodes");
    assert_eq!(binary, definition);
    assert_eq!(validate_authored_claim_definition(&binary), Ok(()));

    let json = Zeroizing::new(serde_json::to_vec(&definition).expect("definition has ProtoJSON"));
    let projected: AuthoredClaimDefinition =
        serde_json::from_slice(&json).expect("definition decodes from ProtoJSON");
    assert_eq!(projected, definition);
    assert_eq!(validate_authored_claim_definition(&projected), Ok(()));
    assert!(!format!("{projected:?}").contains(LOCALE_LABEL));
}

#[test]
fn authored_claim_accepts_absent_optional_metadata_without_inference() {
    let definition = base_definition();
    assert_eq!(validate_authored_claim_definition(&definition), Ok(()));
    let wire = Zeroizing::new(definition.try_encode_to_vec().expect("definition encodes"));
    let decoded = AuthoredClaimDefinition::decode_from_slice(&wire).expect("definition decodes");
    assert_eq!(decoded.sensitivity, definition.sensitivity);
    assert!(decoded.display_metadata.is_empty());
    assert!(decoded.credential_format_mappings.is_empty());
}

#[test]
fn authored_claim_requires_identifier_type_namespace_and_explicit_sensitivity() {
    assert_invalid(&AuthoredClaimDefinition::default(), Reason::EmptyClaimId);
    let mut definition = base_definition();
    definition.identifier = "a".repeat(MAX_CLAIM_ID_BYTES.saturating_add(1)).into();
    assert_invalid(&definition, Reason::ClaimIdTooLong);
    definition.identifier = "sub/*".to_owned().into();
    assert_invalid(&definition, Reason::InvalidClaimPath);

    let mut definition = base_definition();
    definition.value_type = EnumValue::from(900);
    assert_invalid(&definition, Reason::InvalidClaimType);

    let mut definition = base_definition();
    definition.namespace = "foo bar".to_owned().into();
    assert_invalid(&definition, Reason::InvalidClaimNamespace);

    let mut definition = base_definition();
    definition.sensitivity = ClaimSensitivity::CLAIM_SENSITIVITY_UNSPECIFIED.into();
    assert_invalid(&definition, Reason::InvalidClaimSensitivity);
    definition.sensitivity = EnumValue::from(900);
    assert_invalid(&definition, Reason::InvalidClaimSensitivity);
    assert_eq!(
        IdentityCoreErrorReason::from(ClaimsError::InvalidInput(Reason::InvalidClaimSensitivity)),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_SENSITIVITY,
    );
}

#[test]
fn authored_claim_rejects_malformed_and_case_duplicate_locales_and_blank_text() {
    let mut invalid_label = display("de");
    invalid_label.label = "\t".to_owned().into();
    let mut invalid_description = display("de");
    invalid_description.description = Some(String::new().into());
    let cases = [
        vec![display("en-US"), display("EN-us")],
        vec![display("en-US-u")],
        vec![display("en_US")],
        vec![display("")],
        vec![invalid_label],
        vec![invalid_description],
    ];
    for display_metadata in cases {
        let mut definition = base_definition();
        definition.display_metadata = display_metadata.into();
        assert_invalid(&definition, Reason::InvalidClaimDisplayMetadata);
    }
}

#[test]
fn authored_claim_requires_a_single_exact_location_per_format_and_profile() {
    let mut missing_target = CredentialFormatMapping::default();
    missing_target.profile_id = PROFILE.to_owned().into();
    let cases = [
        vec![missing_target],
        vec![
            mapping(Target::SdJwtVc(json_location(vec![member("first")]))),
            mapping(Target::SdJwtVc(json_location(vec![member("alternate")]))),
        ],
        vec![mapping(Target::SdJwtVc(json_location(vec![selector(
            Selector::ArrayIndex(0),
        )])))],
        vec![mapping(Target::SdJwtVc(json_location(vec![
            member("name"),
            JsonClaimSelector::default(),
        ])))],
        vec![mapping(Target::MsoMdoc(mdoc_location("")))],
    ];
    for credential_format_mappings in cases {
        let mut definition = base_definition();
        definition.credential_format_mappings = credential_format_mappings.into();
        assert_invalid(&definition, Reason::InvalidCredentialFormatMapping);
    }
}

#[test]
fn authored_claim_bounds_entry_counts_and_json_selectors() {
    let mut definition = base_definition();
    definition.display_metadata = vec![display("en"); 33].into();
    assert_invalid(&definition, Reason::AuthoredClaimMetadataLimitExceeded);
    definition.display_metadata.clear();
    definition.credential_format_mappings =
        vec![mapping(Target::MsoMdoc(mdoc_location("age_over_18"))); 33].into();
    assert_invalid(&definition, Reason::AuthoredClaimMetadataLimitExceeded);

    let too_deep = vec![member("names"); MAX_CLAIM_PATH_DEPTH.saturating_add(1)];
    let too_wide = vec![member(
        &"a".repeat(MAX_CLAIM_PATH_SEGMENT_BYTES.saturating_add(1)),
    )];
    for segments in [too_deep, too_wide] {
        definition.credential_format_mappings =
            vec![mapping(Target::SdJwtVc(json_location(segments)))].into();
        assert_invalid(&definition, Reason::InvalidCredentialFormatMapping);
    }
}

#[test]
fn authored_claim_protojson_rejects_unknown_fields_and_ambiguous_selectors() {
    assert!(
        serde_json::from_str::<AuthoredClaimDefinition>(r#"{"displayLabel":"guess"}"#).is_err()
    );
    assert!(serde_json::from_str::<JsonClaimSelector>(r#"{"member":"0","arrayIndex":0}"#).is_err());
}

#[test]
fn authored_display_matches_complete_locale_case_insensitively() {
    let mut definition = base_definition();
    assert_eq!(find_authored_claim_display(&definition, "en-GB"), Ok(None));
    let mut regional = display("en-GB");
    regional.description = Some("Regional text".to_owned().into());
    definition.display_metadata = vec![display("en"), regional].into();

    let selected = find_authored_claim_display(&definition, "EN-gb")
        .expect("valid locale")
        .expect("exact locale present");
    assert_eq!(selected.locale.as_str(), "en-GB");
    assert_eq!(
        selected.description.as_ref().map(|text| text.as_str()),
        Some("Regional text")
    );
    assert_eq!(find_authored_claim_display(&definition, "en-US"), Ok(None));
}

#[test]
fn authored_display_rejects_invalid_locale_and_malformed_or_oversized_catalog() {
    let mut definition = base_definition();
    let invalid = Err(ClaimsError::InvalidInput(
        Reason::InvalidClaimDisplayMetadata,
    ));
    assert_eq!(find_authored_claim_display(&definition, "en_US"), invalid);
    let long_locale = format!("en-x{}", "-abcdefgh".repeat(8));
    assert_eq!(
        find_authored_claim_display(&definition, &long_locale),
        invalid
    );

    definition.display_metadata = vec![display("en"), display("en-GB"), display("EN-gb")].into();
    assert_eq!(find_authored_claim_display(&definition, "en"), invalid);

    definition.display_metadata = vec![display("en"); 33].into();
    assert_eq!(
        find_authored_claim_display(&definition, "en"),
        Err(ClaimsError::InvalidInput(
            Reason::AuthoredClaimMetadataLimitExceeded
        ))
    );
}
