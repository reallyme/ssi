// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    CatalogueSchemaCompatibility, CatalogueSchemaDialect,
};
use thiserror::Error;

use super::json::{parse_strict, Kind, StrictObject};
use super::{object, string, CatalogueError};

const DRAFT_4: &str = "http://json-schema.org/draft-04/schema#";
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

include!("generated/validate_schema_dialect_models_api.rs");

type Result<T> = core::result::Result<T, CatalogueSchemaDialectError>;

include!("generated/validate_schema_dialect_operations_api.rs");

fn validate_catalogue_schema_dialect_impl(
    request: &CatalogueSchemaCompatibility,
) -> Result<CatalogueSchemaDialect> {
    let parsed = parse_strict(request.schema_json.as_slice())?;
    match_schema(object(&parsed)?, request.expected_dialect.as_known())
}

pub(super) fn match_schema(
    schema: &StrictObject,
    expected: Option<CatalogueSchemaDialect>,
) -> Result<CatalogueSchemaDialect> {
    use CatalogueSchemaDialect as Dialect;
    use CatalogueSchemaDialectError as Error;
    let selected = match expected {
        Some(dialect @ (Dialect::Draft4 | Dialect::Draft202012)) => dialect,
        _ => return Err(Error::Dialect),
    };
    let label = if selected == Dialect::Draft4 {
        DRAFT_4
    } else {
        DRAFT_2020_12
    };
    if schema.get("$schema").map(string).transpose()? != Some(label) {
        return Err(Error::Dialect);
    }
    check_schema_keywords(schema, selected, label)?;
    Ok(selected)
}

fn check_schema_keywords(
    schema: &StrictObject,
    dialect: CatalogueSchemaDialect,
    meta_schema: &str,
) -> Result<()> {
    use CatalogueSchemaDialectError as Error;
    if schema
        .get("$schema")
        .map(string)
        .transpose()?
        .is_some_and(|label| label != meta_schema)
    {
        return Err(Error::Dialect);
    }
    if dialect == CatalogueSchemaDialect::Draft4 {
        for keyword in [
            "$defs",
            "$id",
            "$anchor",
            "$dynamicRef",
            "$dynamicAnchor",
            "$vocabulary",
            "const",
            "if",
            "then",
            "else",
            "contains",
            "propertyNames",
            "dependentSchemas",
            "dependentRequired",
            "prefixItems",
            "minContains",
            "maxContains",
            "unevaluatedProperties",
            "unevaluatedItems",
        ] {
            if schema.get(keyword).is_some() {
                return Err(Error::Vocabulary);
            }
        }
        if schema
            .get("$ref")
            .map(string)
            .transpose()?
            .is_some_and(|reference| reference == "#/$defs" || reference.starts_with("#/$defs/"))
        {
            return Err(Error::Vocabulary);
        }
        if ["exclusiveMinimum", "exclusiveMaximum"]
            .iter()
            .any(|keyword| {
                schema.get(keyword).is_some_and(|value| {
                    !matches!(value.kind.as_ref(), Some(Kind::BooleanValue(_)))
                })
            })
        {
            return Err(Error::Vocabulary);
        }
    } else if schema.get("additionalItems").is_some()
        || schema.get("items").and_then(|v| v.as_array()).is_some()
    {
        return Err(Error::Vocabulary);
    }
    for name in [
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependencies",
        "dependentSchemas",
    ] {
        if let Some(value) = schema.get(name) {
            for entry in &object(value)?.members {
                if let Some(Kind::ObjectValue(subschema)) = entry.value.kind.as_ref() {
                    check_schema_keywords(subschema, dialect, meta_schema)?;
                }
            }
        }
    }
    for name in [
        "items",
        "additionalItems",
        "additionalProperties",
        "contains",
        "propertyNames",
        "if",
        "then",
        "else",
        "unevaluatedProperties",
        "unevaluatedItems",
        "not",
        "allOf",
        "anyOf",
        "oneOf",
        "prefixItems",
    ] {
        match schema.get(name).and_then(|value| value.kind.as_ref()) {
            Some(Kind::ObjectValue(child)) => check_schema_keywords(child, dialect, meta_schema)?,
            Some(Kind::ArrayValue(children)) => {
                for child in &children.values {
                    if let Some(Kind::ObjectValue(child)) = child.kind.as_ref() {
                        check_schema_keywords(child, dialect, meta_schema)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
