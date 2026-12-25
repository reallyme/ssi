// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DID Core service validation for EBSI registry documents.

use std::collections::BTreeSet;

use reallyme_ssi_proto::generated::legacy_json::{
    legacy_json_value::Kind, LegacyJsonObject, LegacyJsonValue,
};
use url::Url;

use crate::{DidEbsiError, DidEbsiErrorReason};

pub(super) fn validate_services(object: &LegacyJsonObject) -> Result<(), DidEbsiError> {
    let Some(services) = object.get("service") else {
        return Ok(());
    };
    let services = services
        .as_array()
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    let mut identifiers = BTreeSet::new();
    for value in services {
        let service = value
            .as_object()
            .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
        let identifier = required_string(service, "id")?;
        if Url::parse(identifier).is_err() || !identifiers.insert(identifier) {
            return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
        }
        validate_service_types(service.get("type"))?;
        validate_service_endpoint(service.get("serviceEndpoint"))?;
    }
    Ok(())
}

fn validate_service_types(value: Option<&LegacyJsonValue>) -> Result<(), DidEbsiError> {
    match value.and_then(|v| v.kind.as_ref()) {
        Some(Kind::StringValue(value)) if !value.is_empty() => Ok(()),
        Some(Kind::ArrayValue(array)) if !array.values.is_empty() => {
            let values = &array.values;
            let mut unique = BTreeSet::new();
            for value in values {
                let value = value
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
                if !unique.insert(value) {
                    return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
                }
            }
            Ok(())
        }
        _ => Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
    }
}

fn validate_service_endpoint(value: Option<&LegacyJsonValue>) -> Result<(), DidEbsiError> {
    match value.and_then(|v| v.kind.as_ref()) {
        Some(Kind::StringValue(uri)) if Url::parse(uri).is_ok() => Ok(()),
        Some(Kind::ObjectValue(_)) => Ok(()),
        Some(Kind::ArrayValue(array)) if !array.values.is_empty() => {
            let values = &array.values;
            for (index, value) in values.iter().enumerate() {
                let preceding = values
                    .get(..index)
                    .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
                if preceding.contains(value) {
                    return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
                }
                match value.kind.as_ref() {
                    Some(Kind::StringValue(uri)) if Url::parse(uri).is_ok() => {}
                    Some(Kind::ObjectValue(_)) => {}
                    _ => return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
                }
            }
            Ok(())
        }
        _ => Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
    }
}

fn required_string<'a>(object: &'a LegacyJsonObject, name: &str) -> Result<&'a str, DidEbsiError> {
    object
        .get(name)
        .and_then(LegacyJsonValue::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))
}
