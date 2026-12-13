// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    CatalogueSchemaCompatibility, CatalogueSchemaDialect,
};
use thiserror::Error;

use super::json::{parse_strict, StrictObject, StrictValue};
use super::{object, string, CatalogueError};

const DRAFT_4: &str = "http://json-schema.org/draft-04/schema#";
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// Failure to admit a TS11 JSON Schema under its explicitly configured dialect.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CatalogueSchemaDialectError {
    /// The bounded schema document could not be parsed.
    #[error(transparent)]
    Document(#[from] CatalogueError),
    /// The document did not declare the expected supported dialect.
    #[error("unexpected catalogue schema dialect")]
    Dialect,
    /// The schema combines keywords from incompatible dialects.
    #[error("incompatible catalogue schema vocabulary")]
    Vocabulary,
}

type Result<T> = core::result::Result<T, CatalogueSchemaDialectError>;

/// Check dialect selection and known TS11 vocabulary conflicts before compilation.
///
/// A Draft 4 meta-schema declaration cannot authorize the newer $defs vocabulary.
/// Use the returned dialect to configure the JSON Schema implementation.
pub fn validate_catalogue_schema_dialect(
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
            if schema.contains_key(keyword) {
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
                schema
                    .get(*keyword)
                    .is_some_and(|value| !matches!(value, StrictValue::Bool(_)))
            })
        {
            return Err(Error::Vocabulary);
        }
    } else if schema.contains_key("additionalItems")
        || matches!(schema.get("items"), Some(StrictValue::Array(_)))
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
            for subschema in object(value)?.values() {
                if let StrictValue::Object(subschema) = subschema {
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
        match schema.get(name) {
            Some(StrictValue::Object(child)) => check_schema_keywords(child, dialect, meta_schema)?,
            Some(StrictValue::Array(children)) => {
                for child in children {
                    if let StrictValue::Object(child) = child {
                        check_schema_keywords(child, dialect, meta_schema)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
