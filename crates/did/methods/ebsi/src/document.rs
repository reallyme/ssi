// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure validation for legal-entity did:ebsi registry documents.

use std::collections::{BTreeMap, BTreeSet};

use reallyme_ssi_proto::generated::legacy_json::{
    legacy_json_value::Kind, LegacyJsonObject, LegacyJsonValue,
};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::did_url::validate_absolute_did_url;
use crate::jwk::validate_public_jwk;
use crate::jwk::EbsiJwkPurposes;
use crate::{parse_did_ebsi, DidEbsiError, DidEbsiErrorReason};

mod validate_service;

use validate_service::validate_services;

const DID_CORE_CONTEXT: &str = "https://www.w3.org/ns/did/v1";
const LEGACY_EBSI_DID_CONTEXT: &str = "https://w3id.org/did/v1";
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];
include!("generated/document_models_api.rs");

impl Default for DidEbsiDocumentLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            max_depth: 32,
            max_nodes: 4096,
        }
    }
}

include!("generated/document_methods_api.rs");

impl DidEbsiDocument {
    fn id_impl(&self) -> Option<&str> {
        self.value.get("id").and_then(LegacyJsonValue::as_str)
    }

    fn as_bytes_impl(&self) -> &[u8] {
        &self.encoded
    }

    fn has_verification_method_impl(&self, identifier: &str) -> bool {
        self.verification_method(identifier).is_some()
    }

    fn capability_invocation_contains_impl(&self, identifier: &str) -> bool {
        relationship_identifiers(&self.value, "capabilityInvocation")
            .is_some_and(|values| values.contains(&identifier))
    }

    fn is_effectively_deactivated_impl(&self) -> bool {
        controller_values(&self.value).is_none_or(|values| values.is_empty())
            || relationship_identifiers(&self.value, "capabilityInvocation")
                .is_none_or(|values| values.is_empty())
    }

    pub(crate) fn verification_method(&self, identifier: &str) -> Option<&LegacyJsonObject> {
        self.value
            .get("verificationMethod")
            .and_then(LegacyJsonValue::as_array)
            .and_then(|values| {
                values.iter().find_map(|value| {
                    value.as_object().filter(|method| {
                        method.get("id").and_then(LegacyJsonValue::as_str) == Some(identifier)
                    })
                })
            })
    }
}

impl core::fmt::Debug for DidEbsiDocument {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidEbsiDocument(<redacted>)")
    }
}

impl Zeroize for DidEbsiDocument {
    fn zeroize(&mut self) {
        self.value.zeroize();
        self.encoded.zeroize();
        self.encoded.clear();
    }
}

impl Drop for DidEbsiDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidEbsiDocument {}

include!("generated/document_operations_api.rs");

fn parse_and_validate_did_ebsi_document_impl(
    requested_did: &str,
    bytes: &[u8],
    limits: DidEbsiDocumentLimits,
) -> Result<DidEbsiDocument, DidEbsiError> {
    parse_and_validate_did_ebsi_document_for_state(
        requested_did,
        bytes,
        limits,
        DidEbsiDocumentState::Active,
    )
}

fn parse_and_validate_did_ebsi_document_for_state_impl(
    requested_did: &str,
    bytes: &[u8],
    limits: DidEbsiDocumentLimits,
    state: DidEbsiDocumentState,
) -> Result<DidEbsiDocument, DidEbsiError> {
    parse_did_ebsi(requested_did)?;
    if bytes.is_empty() || bytes.len() > limits.max_bytes {
        return Err(DidEbsiError::new(DidEbsiErrorReason::DocumentLimitExceeded));
    }
    let value = identity_core_primitives::validate_json::decode_ordered_document(bytes)
        .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    let mut document = DidEbsiDocument {
        value,
        encoded: Vec::new(),
    };
    validate_shape_limits(&document.value, limits)?;
    validate_document(requested_did, &document.value, state)?;
    document.encoded = bytes.to_vec();
    Ok(document)
}

fn validate_shape_limits(
    value: &LegacyJsonValue,
    limits: DidEbsiDocumentLimits,
) -> Result<(), DidEbsiError> {
    let mut stack = vec![(value, 1usize)];
    let mut nodes = 0usize;
    while let Some((current, depth)) = stack.pop() {
        nodes = nodes
            .checked_add(1)
            .ok_or(DidEbsiError::new(DidEbsiErrorReason::DocumentLimitExceeded))?;
        if nodes > limits.max_nodes || depth > limits.max_depth {
            return Err(DidEbsiError::new(DidEbsiErrorReason::DocumentLimitExceeded));
        }
        let next_depth = depth
            .checked_add(1)
            .ok_or(DidEbsiError::new(DidEbsiErrorReason::DocumentLimitExceeded))?;
        match current.kind.as_ref() {
            Some(Kind::ArrayValue(values)) => {
                stack.extend(values.values.iter().map(|item| (item, next_depth)))
            }
            Some(Kind::ObjectValue(values)) => {
                stack.extend(
                    values
                        .members
                        .iter()
                        .map(|entry| &*entry.value)
                        .map(|item| (item, next_depth)),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_document(
    requested_did: &str,
    value: &LegacyJsonValue,
    state: DidEbsiDocumentState,
) -> Result<(), DidEbsiError> {
    let object = value
        .as_object()
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    if object.get("id").and_then(LegacyJsonValue::as_str) != Some(requested_did) {
        return Err(DidEbsiError::new(
            DidEbsiErrorReason::DocumentIdentifierMismatch,
        ));
    }
    validate_context(object)?;
    validate_also_known_as(object)?;
    let controllers = validate_controllers(object, state)?;
    let controller_count = controllers.len();
    let mut methods = validate_verification_methods(requested_did, object, &controllers)?;
    validate_services(object)?;
    validate_relationships(requested_did, object, &controllers, &mut methods, state)?;
    let invocation_count =
        relationship_identifiers(value, "capabilityInvocation").map_or(0, |values| values.len());
    match state {
        DidEbsiDocumentState::Active if controller_count > 0 && invocation_count > 0 => Ok(()),
        DidEbsiDocumentState::Active => Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
        DidEbsiDocumentState::EffectivelyDeactivated
            if controller_count == 0 || invocation_count == 0 =>
        {
            Ok(())
        }
        DidEbsiDocumentState::EffectivelyDeactivated => {
            Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))
        }
    }
}

fn validate_also_known_as(object: &LegacyJsonObject) -> Result<(), DidEbsiError> {
    let Some(values) = object.get("alsoKnownAs") else {
        return Ok(());
    };
    let values = values
        .as_array()
        .filter(|values| !values.is_empty())
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    let mut unique = BTreeSet::new();
    for value in values {
        let value = value
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
        if Url::parse(value).is_err() || !unique.insert(value) {
            return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
        }
    }
    Ok(())
}

fn validate_context(object: &LegacyJsonObject) -> Result<(), DidEbsiError> {
    let valid = match object.get("@context").and_then(|v| v.kind.as_ref()) {
        Some(Kind::StringValue(value)) => context_is_supported(value),
        Some(Kind::ArrayValue(array)) => {
            let values = &array.values;
            values
                .first()
                .and_then(LegacyJsonValue::as_str)
                .is_some_and(context_is_supported)
                && values
                    .iter()
                    .skip(1)
                    .all(|value| value.as_str().is_some() || value.as_object().is_some())
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))
    }
}

fn context_is_supported(value: &str) -> bool {
    matches!(value, DID_CORE_CONTEXT | LEGACY_EBSI_DID_CONTEXT)
}

fn validate_controllers(
    object: &LegacyJsonObject,
    state: DidEbsiDocumentState,
) -> Result<BTreeSet<&str>, DidEbsiError> {
    let mut controllers = BTreeSet::new();
    match object.get("controller").and_then(|v| v.kind.as_ref()) {
        Some(Kind::StringValue(value)) if valid_controller(value) => {
            controllers.insert(value.as_str());
        }
        Some(Kind::ArrayValue(array)) if !array.values.is_empty() => {
            let values = &array.values;
            for value in values {
                let controller = value
                    .as_str()
                    .filter(|controller| valid_controller(controller))
                    .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
                if !controllers.insert(controller) {
                    return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
                }
            }
        }
        Some(Kind::ArrayValue(values))
            if values.values.is_empty()
                && state == DidEbsiDocumentState::EffectivelyDeactivated => {}
        None => {}
        _ => return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
    }
    Ok(controllers)
}

fn valid_controller(value: &str) -> bool {
    parse_did_ebsi(value).is_ok()
}

fn validate_verification_methods<'a>(
    requested_did: &str,
    object: &'a LegacyJsonObject,
    controllers: &BTreeSet<&str>,
) -> Result<BTreeMap<&'a str, EbsiJwkPurposes>, DidEbsiError> {
    let values = match object
        .get("verificationMethod")
        .and_then(|v| v.kind.as_ref())
    {
        Some(Kind::ArrayValue(values)) => &values.values,
        None => return Ok(BTreeMap::new()),
        _ => return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
    };
    let mut methods = BTreeMap::new();
    for value in values {
        let method = value
            .as_object()
            .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
        let (identifier, purposes) =
            validate_verification_method(requested_did, controllers, method)?;
        if methods.insert(identifier, purposes).is_some() {
            return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
        }
    }
    Ok(methods)
}

fn validate_verification_method<'a>(
    requested_did: &str,
    controllers: &BTreeSet<&str>,
    method: &'a LegacyJsonObject,
) -> Result<(&'a str, EbsiJwkPurposes), DidEbsiError> {
    let identifier = required_string(method, "id")?;
    validate_absolute_did_url(identifier)?;
    let controller = required_string(method, "controller")?;
    if !valid_local_verification_method_id(identifier, requested_did)
        || !valid_controller(controller)
        || (controller != requested_did && !controllers.contains(controller))
        || method.get("type").and_then(LegacyJsonValue::as_str) != Some("JsonWebKey2020")
    {
        return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
    }
    let key = method.get("publicKeyJwk");
    let purposes = validate_public_jwk(key, identifier)?;
    Ok((identifier, purposes))
}

fn validate_relationships<'a>(
    requested_did: &str,
    object: &'a LegacyJsonObject,
    controllers: &BTreeSet<&str>,
    methods: &mut BTreeMap<&'a str, EbsiJwkPurposes>,
    state: DidEbsiDocumentState,
) -> Result<(), DidEbsiError> {
    for name in RELATIONSHIPS {
        let Some(values) = object.get(name) else {
            continue;
        };
        let values = values
            .as_array()
            .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
        if values.is_empty() {
            if state == DidEbsiDocumentState::EffectivelyDeactivated {
                continue;
            }
            return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
        }
        let mut relationship_ids = BTreeSet::new();
        for value in values {
            let (identifier, purposes) = match value.kind.as_ref() {
                Some(Kind::StringValue(reference)) => {
                    validate_absolute_did_url(reference)?;
                    let purposes = *methods
                        .get(reference.as_str())
                        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
                    (reference.as_str(), Some(purposes))
                }
                Some(Kind::ObjectValue(method)) => {
                    let (identifier, purposes) =
                        validate_verification_method(requested_did, controllers, method)?;
                    if methods.insert(identifier, purposes).is_some() {
                        return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
                    }
                    (identifier, Some(purposes))
                }
                _ => return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument)),
            };
            if !relationship_ids.insert(identifier)
                || purposes.is_some_and(|purposes| !purpose_allowed(name, purposes))
            {
                return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument));
            }
        }
    }
    Ok(())
}

fn purpose_allowed(name: &str, purposes: EbsiJwkPurposes) -> bool {
    if name == "keyAgreement" {
        purposes.key_agreement
    } else {
        purposes.signature
    }
}

fn valid_local_verification_method_id(value: &str, did: &str) -> bool {
    value
        .strip_prefix(did)
        .and_then(|suffix| suffix.strip_prefix('#'))
        .is_some_and(|fragment| !fragment.is_empty())
}

fn controller_values(value: &LegacyJsonValue) -> Option<Vec<&str>> {
    match value.get("controller")?.kind.as_ref() {
        Some(Kind::StringValue(controller)) => Some(vec![controller.as_str()]),
        Some(Kind::ArrayValue(values)) => {
            values.values.iter().map(LegacyJsonValue::as_str).collect()
        }
        _ => None,
    }
}

fn relationship_identifiers<'a>(value: &'a LegacyJsonValue, name: &str) -> Option<Vec<&'a str>> {
    value
        .get(name)?
        .as_array()?
        .iter()
        .map(|entry| match entry.kind.as_ref() {
            Some(Kind::StringValue(identifier)) => Some(identifier.as_str()),
            Some(Kind::ObjectValue(method)) => method.get("id").and_then(LegacyJsonValue::as_str),
            _ => None,
        })
        .collect()
}

fn required_string<'a>(object: &'a LegacyJsonObject, name: &str) -> Result<&'a str, DidEbsiError> {
    object
        .get(name)
        .and_then(LegacyJsonValue::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))
}

#[cfg(test)]
#[path = "document_tests.rs"]
mod tests;
