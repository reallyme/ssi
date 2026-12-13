// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::{operations::constant_time::equal, sha2::digest as sha256};
use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    AnnexViAttributeGroup, AnnexViCatalogueRegistration, BindAnnexViCatalogueAttribute,
    BoundAnnexViCatalogueAttribute, CatalogueAttributeDataType,
};
use thiserror::Error;

use super::json::{parse_strict, StrictObject};
use super::validate_schema_dialect::match_schema;
use super::{
    array, compose_catalogue_identifier, member, object, string, validate_attribute_catalogue,
    CatalogueError, CatalogueIdentifierError, CatalogueSchemaDialectError, JSON_SCHEMA_MEDIA_TYPE,
};

/// Failure to bind a TS11 catalogue entry under an approved Annex VI registration.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum AnnexViCatalogueBindingError {
    /// A registration or one of its required components is missing.
    #[error("incomplete Annex VI registration")]
    Registration,
    /// The catalogue entry does not satisfy the TS11 wire schema.
    #[error(transparent)]
    Catalogue(#[from] CatalogueError),
    /// A registered identifier failed its declared layout.
    #[error(transparent)]
    Identifier(#[from] CatalogueIdentifierError),
    /// The identifier, namespace or semantic description does not match.
    #[error("Annex VI catalogue identity mismatch")]
    SemanticBinding,
    /// The registered schema distribution, exact digest or data type differs.
    #[error("Annex VI catalogue schema mismatch")]
    SchemaBinding,
    /// A JSON Schema vocabulary conflict makes the schema incompatible.
    #[error(transparent)]
    Dialect(#[from] CatalogueSchemaDialectError),
    /// The exact authentic-source service is missing or ambiguous.
    #[error("Annex VI authentic-source service mismatch")]
    AuthenticSource,
}

type Result<T> = core::result::Result<T, AnnexViCatalogueBindingError>;

/// Bind a TS11 attribute entry to the exact registration selected by application policy.
///
/// The caller provides the trusted registration rule, including the exact
/// schema digest and authentic-source service. Human-readable labels never
/// participate in the binding.
pub fn bind_annex_vi_catalogue_attribute(
    input: &BindAnnexViCatalogueAttribute,
) -> Result<BoundAnnexViCatalogueAttribute> {
    use AnnexViCatalogueBindingError as Error;
    let rule = input.registration.as_option().ok_or(Error::Registration)?;
    let group = rule
        .group
        .as_known()
        .filter(|group| *group != AnnexViAttributeGroup::Unspecified)
        .ok_or(Error::Registration)?;
    let registered_id = rule.identifier.as_option().ok_or(Error::Registration)?;
    let identifier = compose_catalogue_identifier(registered_id)?;
    let catalogue = parse_strict(input.catalogue_entry_json.as_slice())?;
    let catalogue = object(&catalogue)?;
    validate_attribute_catalogue(catalogue)?;
    let expected_namespace = rule
        .semantic_namespace_uri
        .as_deref()
        .unwrap_or(registered_id.namespace_uri.as_ref());
    let actual_namespace = catalogue
        .get("nameSpace")
        .map(string)
        .transpose()?
        .unwrap_or(registered_id.namespace_uri.as_ref());
    if actual_namespace != expected_namespace
        || string(member(catalogue, "identifier")?)? != identifier.as_str()
        || rule.semantic_description.trim().is_empty()
        || string(member(catalogue, "description")?)? != rule.semantic_description.as_ref()
    {
        return Err(Error::SemanticBinding);
    }

    check_schema(catalogue, rule, input.attribute_schema_json.as_slice())?;
    check_authentic_source(catalogue, rule)?;
    Ok(BoundAnnexViCatalogueAttribute::default()
        .with_group(group)
        .with_catalogue_identifier_uri(identifier.as_str())
        .with_authentic_source_uri(rule.authentic_source_uri.clone())
        .with_schema_sha256(rule.schema_sha256.clone()))
}

fn check_schema(
    catalogue: &StrictObject,
    rule: &AnnexViCatalogueRegistration,
    schema_json: &[u8],
) -> Result<()> {
    use AnnexViCatalogueBindingError as Error;
    let mut matches = 0u8;
    for entry in array(member(catalogue, "distributions")?)? {
        let distribution = object(entry)?;
        if string(member(distribution, "accessURL")?)? == rule.schema_distribution_uri.as_ref()
            && string(member(distribution, "mediaType")?)? == JSON_SCHEMA_MEDIA_TYPE
        {
            matches = matches.saturating_add(1);
        }
    }
    if matches != 1 {
        return Err(Error::SchemaBinding);
    }
    let schema = parse_strict(schema_json)?;
    if !equal(
        sha256(schema_json).as_bytes(),
        rule.schema_sha256.as_slice(),
    ) {
        return Err(Error::SchemaBinding);
    }
    let schema = object(&schema)?;
    match_schema(schema, rule.schema_dialect.as_known())?;
    let expected = match rule.data_type.as_known() {
        Some(CatalogueAttributeDataType::String) => "string",
        Some(CatalogueAttributeDataType::Number) => "number",
        Some(CatalogueAttributeDataType::Integer) => "integer",
        Some(CatalogueAttributeDataType::Boolean) => "boolean",
        Some(CatalogueAttributeDataType::Array) => "array",
        Some(CatalogueAttributeDataType::Object) => "object",
        _ => return Err(Error::Registration),
    };
    if string(member(schema, "type")?)? != expected || schema.contains_key("$ref") {
        return Err(Error::SchemaBinding);
    }
    Ok(())
}

fn check_authentic_source(
    catalogue: &StrictObject,
    rule: &AnnexViCatalogueRegistration,
) -> Result<()> {
    let mut matches = 0u8;
    for entry in array(member(catalogue, "authenticSources")?)? {
        let source = object(entry)?;
        if string(member(source, "endpointURI")?)? == rule.authentic_source_uri.as_ref()
            && string(member(source, "country")?)? == rule.authentic_source_country_code.as_ref()
            && source.get("nationalSubID").map(string).transpose()?
                == rule.authentic_source_local_id.as_deref()
        {
            matches = matches.saturating_add(1);
        }
    }
    if matches == 1 {
        Ok(())
    } else {
        Err(AnnexViCatalogueBindingError::AuthenticSource)
    }
}
