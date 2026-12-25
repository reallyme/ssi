// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use reallyme_crypto::sha2::digest as sha256;
use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    AnnexViAttributeGroup, AnnexViCatalogueRegistration, BindAnnexViCatalogueAttribute,
    BoundAnnexViCatalogueAttribute, CatalogueAttributeDataType, CatalogueIdentifierLayout,
    CatalogueSchemaCompatibility, CatalogueSchemaDialect, RegisteredCatalogueIdentifier,
};
use serde_json::{json, Value};

use super::{
    bind_annex_vi_catalogue_attribute, compose_catalogue_identifier,
    validate_catalogue_schema_dialect, AnnexViCatalogueBindingError, CatalogueIdentifierError,
    CatalogueSchemaDialectError,
};

const NAMESPACE: &str = "https://schema.example/attributes";
const SEMANTIC_NAMESPACE: &str = "urn:example:identity";
const IDENTIFIER: &str = "https://schema.example/attributes/gender/v1";
const DESCRIPTION: &str = "Registered civil-status gender";
const DISTRIBUTION: &str = "https://schema.example/gender.json";
const SOURCE: &str = "https://source.example/attribute";
const SCHEMA: &[u8] =
    br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string"}"#;

fn identifier() -> RegisteredCatalogueIdentifier {
    RegisteredCatalogueIdentifier::default()
        .with_namespace_uri(NAMESPACE)
        .with_local_identifier("gender")
        .with_version("v1")
        .with_layout(CatalogueIdentifierLayout::HttpsLocalThenVersion)
}

fn catalogue_entry() -> Value {
    json!({
        "name": ["Gender"],
        "identifier": IDENTIFIER,
        "nameSpace": SEMANTIC_NAMESPACE,
        "description": DESCRIPTION,
        "distributions": [{"accessURL": DISTRIBUTION, "mediaType": "application/json-schema"}],
        "authenticSources": [{
            "country": "DE",
            "nationalSubID": "civil",
            "endpointDescription": "Official registry",
            "endpointURI": SOURCE
        }]
    })
}

fn binding(entry: &Value, schema: &[u8]) -> BindAnnexViCatalogueAttribute {
    let registration = AnnexViCatalogueRegistration::default()
        .with_group(AnnexViAttributeGroup::Gender)
        .with_identifier(identifier())
        .with_semantic_namespace_uri(SEMANTIC_NAMESPACE)
        .with_semantic_description(DESCRIPTION)
        .with_data_type(CatalogueAttributeDataType::String)
        .with_schema_dialect(CatalogueSchemaDialect::Draft202012)
        .with_schema_distribution_uri(DISTRIBUTION)
        .with_schema_sha256(sha256(SCHEMA).as_bytes().to_vec())
        .with_authentic_source_uri(SOURCE)
        .with_authentic_source_country_code("DE")
        .with_authentic_source_local_id("civil");
    BindAnnexViCatalogueAttribute::default()
        .with_registration(registration)
        .with_catalogue_entry_json(serde_json::to_vec(entry).unwrap())
        .with_attribute_schema_json(schema.to_vec())
}

#[test]
fn annex_vi_binds_exact_registered_semantics_without_labels() {
    let mut entry = catalogue_entry();
    entry["name"] = json!(["Localized label"]);
    let result = bind_annex_vi_catalogue_attribute(&binding(&entry, SCHEMA)).unwrap();
    assert_eq!(result.group.as_known(), Some(AnnexViAttributeGroup::Gender));
    assert_eq!(result.catalogue_identifier_uri.as_ref(), IDENTIFIER);
    assert_eq!(result.authentic_source_uri.as_ref(), SOURCE);
    assert_eq!(result.schema_sha256.as_slice(), sha256(SCHEMA).as_bytes());
}

#[test]
fn annex_vi_mapping_preserves_the_registered_binding_through_protojson() {
    let request = binding(&catalogue_entry(), SCHEMA);
    let encoded_request = serde_json::to_vec(&request).unwrap();
    let decoded_request: BindAnnexViCatalogueAttribute =
        serde_json::from_slice(&encoded_request).unwrap();
    let binding = bind_annex_vi_catalogue_attribute(&decoded_request).unwrap();

    let encoded_binding = serde_json::to_vec(&binding).unwrap();
    let decoded_binding: BoundAnnexViCatalogueAttribute =
        serde_json::from_slice(&encoded_binding).unwrap();
    assert_eq!(
        decoded_binding.group.as_known(),
        Some(AnnexViAttributeGroup::Gender)
    );
    assert_eq!(
        decoded_binding.catalogue_identifier_uri.as_ref(),
        IDENTIFIER
    );
    assert_eq!(decoded_binding.authentic_source_uri.as_ref(), SOURCE);
    assert_eq!(
        decoded_binding.schema_sha256.as_slice(),
        sha256(SCHEMA).as_bytes()
    );
}

#[test]
fn annex_vi_rejects_lookalikes_schema_substitution_and_wrong_sources() {
    use AnnexViCatalogueBindingError as Error;
    for (key, value) in [
        ("identifier", "https://schema.example/attributes/sex/v1"),
        ("identifier", "https://schema.example/attributes/gender/v2"),
        ("nameSpace", NAMESPACE),
        ("description", "ISO mdoc sex"),
    ] {
        let mut entry = catalogue_entry();
        entry
            .as_object_mut()
            .unwrap()
            .insert(key.to_owned(), json!(value));
        assert!(matches!(
            bind_annex_vi_catalogue_attribute(&binding(&entry, SCHEMA)),
            Err(Error::SemanticBinding)
        ));
    }
    let entry = catalogue_entry();
    let changed_schema =
        br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"integer"}"#;
    let input = binding(&entry, changed_schema);
    assert!(matches!(
        bind_annex_vi_catalogue_attribute(&input),
        Err(Error::SchemaBinding)
    ));
    let rule = input
        .registration
        .as_option()
        .unwrap()
        .clone()
        .with_schema_sha256(sha256(changed_schema).as_bytes().to_vec());
    let input = input.with_registration(rule);
    assert!(matches!(
        bind_annex_vi_catalogue_attribute(&input),
        Err(Error::SchemaBinding)
    ));

    let mut wrong_distribution = catalogue_entry();
    *wrong_distribution
        .pointer_mut("/distributions/0/accessURL")
        .unwrap() = json!("https://other.example/gender.json");
    assert!(matches!(
        bind_annex_vi_catalogue_attribute(&binding(&wrong_distribution, SCHEMA)),
        Err(Error::SchemaBinding)
    ));

    let mut wrong_source = catalogue_entry();
    *wrong_source
        .pointer_mut("/authenticSources/0/country")
        .unwrap() = json!("FR");
    assert!(matches!(
        bind_annex_vi_catalogue_attribute(&binding(&wrong_source, SCHEMA)),
        Err(Error::AuthenticSource)
    ));

    let mut duplicate_source = catalogue_entry();
    let source = duplicate_source
        .pointer("/authenticSources/0")
        .unwrap()
        .clone();
    duplicate_source["authenticSources"] = json!([source.clone(), source]);
    assert!(matches!(
        bind_annex_vi_catalogue_attribute(&binding(&duplicate_source, SCHEMA)),
        Err(Error::AuthenticSource)
    ));
}

#[test]
fn identifier_composes_explicit_https_and_urn_component_layouts() {
    assert_eq!(
        compose_catalogue_identifier(&identifier())
            .unwrap()
            .as_str(),
        IDENTIFIER
    );
    for namespace in ["https://schema.example", "https://schema.example/"] {
        let input = identifier().with_namespace_uri(namespace);
        assert_eq!(
            compose_catalogue_identifier(&input).unwrap().as_str(),
            "https://schema.example/gender/v1"
        );
    }
    let input = identifier()
        .with_layout(CatalogueIdentifierLayout::UrnLocalThenVersion)
        .with_namespace_uri("urn:example:attributes")
        .with_local_identifier("permit:family/document")
        .with_version("2025.1");
    assert_eq!(
        compose_catalogue_identifier(&input).unwrap().as_str(),
        "urn:example:attributes:permit%3Afamily%2Fdocument:2025.1"
    );
}

#[test]
fn identifier_rejects_missing_ambiguous_and_mismatched_components() {
    use CatalogueIdentifierError as Error;
    for version in ["", "..", " v2", "v2\n"] {
        assert_eq!(
            compose_catalogue_identifier(&identifier().with_version(version)),
            Err(Error::Component)
        );
    }
    for namespace in [
        "attributes",
        "https://schema.example/attributes?x=1",
        "https://schema.example/attributes#child",
        "https://schema.example/a/%2e%2e/attributes",
    ] {
        assert_eq!(
            compose_catalogue_identifier(&identifier().with_namespace_uri(namespace)),
            Err(Error::Namespace)
        );
    }
    assert_eq!(
        compose_catalogue_identifier(&identifier().with_namespace_uri("urn:example:attributes")),
        Err(Error::Layout)
    );
}

fn dialect(
    schema: &[u8],
    expected: CatalogueSchemaDialect,
) -> Result<CatalogueSchemaDialect, CatalogueSchemaDialectError> {
    validate_catalogue_schema_dialect(
        &CatalogueSchemaCompatibility::default()
            .with_expected_dialect(expected)
            .with_schema_json(schema.to_vec()),
    )
}

#[test]
fn dialect_admits_draft_four_definitions_and_2020_12_defs() {
    use CatalogueSchemaDialect as D;
    assert_eq!(
        dialect(
            br##"{"$schema":"http://json-schema.org/draft-04/schema#","definitions":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/definitions/a"}},"enum":[{"$defs":"instance data"}]}"##,
            D::Draft4,
        ),
        Ok(D::Draft4)
    );
    assert_eq!(
        dialect(
            br##"{"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/a"}}}"##,
            D::Draft202012,
        ),
        Ok(D::Draft202012)
    );
}

#[test]
fn dialect_rejects_draft_four_with_modern_defs_even_when_nested() {
    use CatalogueSchemaDialect as D;
    use CatalogueSchemaDialectError as Error;
    for input in [
        &br#"{"$schema":"http://json-schema.org/draft-04/schema#","$defs":{"a":{"type":"string"}}}"#[..],
        br#"{"$schema":"http://json-schema.org/draft-04/schema#","properties":{"x":{"$defs":{}}}}"#,
        br##"{"$schema":"http://json-schema.org/draft-04/schema#","properties":{"x":{"$ref":"#/$defs/a"}}}"##,
    ] {
        assert_eq!(dialect(input, D::Draft4), Err(Error::Vocabulary));
    }
    assert_eq!(dialect(SCHEMA, D::Draft4), Err(Error::Dialect));
    assert_eq!(
        dialect(
            br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","items":[{"type":"string"}]}"#,
            D::Draft202012,
        ),
        Err(Error::Vocabulary)
    );
}
