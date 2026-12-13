// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::{
    validate_attestation_catalogue_json, validate_attribute_catalogue_json, CatalogueErrorReason,
    ATTESTATION, ATTRIBUTE,
};
use serde_json::{json, Value};

fn fixture(input: &[u8]) -> Value {
    serde_json::from_slice(input).expect("catalogue fixture must contain valid JSON")
}

fn encode(entry: &Value) -> Vec<u8> {
    serde_json::to_vec(entry).expect("catalogue fixture must serialize")
}

fn remove_member(object: &mut Value, field: &str) {
    assert!(
        object
            .as_object_mut()
            .expect("catalogue fixture contains an object")
            .remove(field)
            .is_some(),
        "fixture must contain {field}"
    );
}

fn assert_attribute_error(entry: &Value, expected: CatalogueErrorReason) {
    assert_eq!(
        validate_attribute_catalogue_json(&encode(entry)).map_err(|error| error.reason()),
        Err(expected)
    );
}

fn assert_attestation_error(entry: &Value, expected: CatalogueErrorReason) {
    assert_eq!(
        validate_attestation_catalogue_json(&encode(entry)).map_err(|error| error.reason()),
        Err(expected)
    );
}

#[test]
fn attribute_catalogue_requires_every_mandatory_member() {
    let original = fixture(ATTRIBUTE);
    for field in [
        "name",
        "identifier",
        "description",
        "distributions",
        "authenticSources",
    ] {
        let mut entry = original.clone();
        remove_member(&mut entry, field);
        assert_attribute_error(&entry, CatalogueErrorReason::MissingMember);
    }
}

#[test]
fn attribute_catalogue_requires_nonempty_declared_collections() {
    let original = fixture(ATTRIBUTE);
    for field in ["authenticSources", "contactInfo", "distributions"] {
        let mut entry = original.clone();
        entry[field] = json!([]);
        assert_attribute_error(&entry, CatalogueErrorReason::EmptyCollection);
    }

    let mut entry = original;
    remove_member(&mut entry, "contactInfo");
    assert!(validate_attribute_catalogue_json(&encode(&entry)).is_ok());
}

#[test]
fn attribute_distribution_requires_access_url_and_media_type() {
    let original = fixture(ATTRIBUTE);
    for field in ["accessURL", "mediaType"] {
        let mut entry = original.clone();
        remove_member(&mut entry["distributions"][0], field);
        assert_attribute_error(&entry, CatalogueErrorReason::MissingMember);
    }
}

#[test]
fn attribute_data_service_requires_country_description_and_endpoint_uri() {
    let original = fixture(ATTRIBUTE);
    for field in ["country", "endpointDescription", "endpointURI"] {
        let mut entry = original.clone();
        remove_member(&mut entry["authenticSources"][0], field);
        assert_attribute_error(&entry, CatalogueErrorReason::MissingMember);
    }

    // The prose's endpointURL spelling is absent from the published wire schema.
    let mut entry = original;
    let service = &mut entry["authenticSources"][0];
    service["endpointURL"] = service["endpointURI"].clone();
    remove_member(service, "endpointURI");
    assert_attribute_error(&entry, CatalogueErrorReason::MissingMember);
    entry["authenticSources"][0]["endpointURI"] = json!("https://example.eu/source");
    assert_attribute_error(&entry, CatalogueErrorReason::UnknownMember);
}

#[test]
fn attribute_descriptions_and_legal_basis_are_scalar_strings() {
    let original = fixture(ATTRIBUTE);
    let mut entry = original.clone();
    entry["description"] = json!(["Current family name"]);
    assert_attribute_error(&entry, CatalogueErrorReason::InvalidMember);

    let mut entry = original.clone();
    entry["authenticSources"][0]["endpointDescription"] = json!({"en": "National source"});
    assert_attribute_error(&entry, CatalogueErrorReason::InvalidMember);

    let mut entry = original;
    entry["legalBasis"] = json!(["CIR 2025/1569"]);
    assert_attribute_error(&entry, CatalogueErrorReason::InvalidMember);
    remove_member(&mut entry, "legalBasis");
    assert!(validate_attribute_catalogue_json(&encode(&entry)).is_ok());
}

#[test]
fn attribute_catalogue_validates_each_wire_field_type() {
    let original = fixture(ATTRIBUTE);
    for (field, value) in [
        ("name", json!([true])),
        ("identifier", Value::Null),
        ("description", json!({"en": "name"})),
        (
            "semanticDataSpecification",
            json!(["https://example.eu/spec"]),
        ),
        (
            "distributions",
            json!({"accessURL": "https://example.eu/schema"}),
        ),
        ("nameSpace", json!(false)),
        ("contactInfo", json!("https://example.eu/contact")),
        ("legalBasis", json!(["CIR 2025/1569"])),
        ("authenticSources", json!({"country": "IT"})),
    ] {
        let mut entry = original.clone();
        entry[field] = value;
        assert_attribute_error(&entry, CatalogueErrorReason::InvalidMember);
    }

    for field in ["identifier", "semanticDataSpecification", "nameSpace"] {
        let mut entry = original.clone();
        entry[field] = json!("./relative");
        assert_attribute_error(&entry, CatalogueErrorReason::InvalidUri);
    }
    let mut entry = original;
    entry["contactInfo"] = json!(["./relative"]);
    assert_attribute_error(&entry, CatalogueErrorReason::InvalidUri);
}

#[test]
fn attribute_catalogue_accepts_each_optional_member_omission() {
    let original = fixture(ATTRIBUTE);
    for field in [
        "semanticDataSpecification",
        "nameSpace",
        "contactInfo",
        "legalBasis",
    ] {
        let mut entry = original.clone();
        remove_member(&mut entry, field);
        assert!(validate_attribute_catalogue_json(&encode(&entry)).is_ok());
    }
}

#[test]
fn attribute_data_service_enforces_scalar_fields_and_optional_national_sub_id() {
    let original = fixture(ATTRIBUTE);
    for (field, value) in [
        ("country", json!(1)),
        ("endpointDescription", json!(["National source"])),
        ("endpointURI", Value::Null),
        ("nationalSubID", json!({"id": "local"})),
    ] {
        let mut entry = original.clone();
        entry["authenticSources"][0][field] = value;
        assert_attribute_error(&entry, CatalogueErrorReason::InvalidMember);
    }

    let mut entry = original.clone();
    entry["authenticSources"][0]["endpointURI"] = json!("./relative");
    assert_attribute_error(&entry, CatalogueErrorReason::InvalidUri);

    let mut entry = original;
    remove_member(&mut entry["authenticSources"][0], "nationalSubID");
    assert!(validate_attribute_catalogue_json(&encode(&entry)).is_ok());
}

#[test]
fn attribute_catalogue_rejects_extra_members_in_nested_entries() {
    let original = fixture(ATTRIBUTE);
    for field in ["authenticSources", "distributions"] {
        let mut entry = original.clone();
        entry[field][0]["unexpected"] = json!(true);
        assert_attribute_error(&entry, CatalogueErrorReason::UnknownMember);
    }
}

#[test]
fn attestation_catalogue_requires_every_mandatory_member() {
    let original = fixture(ATTESTATION);
    for field in [
        "version",
        "rulebookURI",
        "attestationLoS",
        "bindingType",
        "supportedFormats",
        "schemaURIs",
    ] {
        let mut entry = original.clone();
        remove_member(&mut entry, field);
        assert_attestation_error(&entry, CatalogueErrorReason::MissingMember);
    }
}

#[test]
fn attestation_catalogue_allows_omitting_id_and_trust_authorities() {
    let original = fixture(ATTESTATION);
    let mut entry = original.clone();
    remove_member(&mut entry, "id");
    remove_member(&mut entry, "trustedAuthorities");
    assert_eq!(
        validate_attestation_catalogue_json(&encode(&entry))
            .map(|summary| summary.trust_authority_count),
        Ok(0)
    );

    let mut entry = original.clone();
    entry["id"] = json!("not-a-uuid");
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidUuid);

    let mut entry = original;
    entry["trustedAuthorities"] = Value::Null;
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidMember);
}

#[test]
fn attestation_catalogue_rejects_extra_members() {
    let original = fixture(ATTESTATION);
    let mut entry = original.clone();
    entry["unexpected"] = json!(true);
    assert_attestation_error(&entry, CatalogueErrorReason::UnknownMember);

    let mut entry = original.clone();
    entry["schemaURIs"][0]["unexpected"] = json!(true);
    assert_attestation_error(&entry, CatalogueErrorReason::UnknownMember);

    let mut entry = original;
    entry["trustedAuthorities"][0]["unexpected"] = json!(true);
    assert_attestation_error(&entry, CatalogueErrorReason::UnknownMember);
}

#[test]
fn attestation_schema_entry_requires_format_identifier_and_uri() {
    let original = fixture(ATTESTATION);
    for field in ["formatIdentifier", "uri"] {
        let mut entry = original.clone();
        remove_member(&mut entry["schemaURIs"][0], field);
        assert_attestation_error(&entry, CatalogueErrorReason::MissingMember);
    }
}

#[test]
fn attestation_catalogue_enforces_level_of_security_labels() {
    let mut entry = fixture(ATTESTATION);
    for label in [
        "iso_18045_high",
        "iso_18045_moderate",
        "iso_18045_enhanced-basic",
        "iso_18045_basic",
    ] {
        entry["attestationLoS"] = json!(label);
        assert!(validate_attestation_catalogue_json(&encode(&entry)).is_ok());
    }
    entry["attestationLoS"] = json!("high");
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidMember);
}

#[test]
fn attestation_catalogue_enforces_binding_type_labels() {
    let mut entry = fixture(ATTESTATION);
    for label in ["claim", "key", "biometric", "none"] {
        entry["bindingType"] = json!(label);
        assert!(validate_attestation_catalogue_json(&encode(&entry)).is_ok());
    }
    entry["bindingType"] = json!("holder");
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidMember);
}

#[test]
fn attestation_catalogue_enforces_supported_format_labels() {
    let mut entry = fixture(ATTESTATION);
    for format in [
        "dc+sd-jwt",
        "mso_mdoc",
        "jwt_vc_json",
        "jwt_vc_json-ld",
        "ldp_vc",
    ] {
        entry["supportedFormats"] = json!([format]);
        entry["schemaURIs"] = json!([{
            "formatIdentifier": format,
            "uri": "https://example.eu/schema/pid"
        }]);
        assert!(validate_attestation_catalogue_json(&encode(&entry)).is_ok());
    }
    entry["supportedFormats"] = json!(["unknown"]);
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidMember);

    entry["supportedFormats"] = json!(["mso_mdoc"]);
    entry["schemaURIs"][0]["formatIdentifier"] = json!("unknown");
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidMember);
}

#[test]
fn attestation_catalogue_enforces_trust_authority_framework_labels() {
    let mut entry = fixture(ATTESTATION);
    for (framework, value) in [
        ("aki", "AQID"),
        ("etsi_tl", "https://example.eu/trusted-list"),
        ("openid_federation", "https://example.eu/trust-anchor"),
    ] {
        let authority = &mut entry["trustedAuthorities"][0];
        authority["frameworkType"] = json!(framework);
        authority["value"] = json!(value);
        assert!(validate_attestation_catalogue_json(&encode(&entry)).is_ok());
    }
    entry["trustedAuthorities"][0]["frameworkType"] = json!("unknown");
    assert_attestation_error(&entry, CatalogueErrorReason::InvalidMember);
}
