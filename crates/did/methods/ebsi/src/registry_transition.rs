// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact public-state transitions for authenticated EBSI registry writes.

use std::collections::{BTreeMap, BTreeSet};

use reallyme_ssi_proto::generated::legacy_json::{
    legacy_json_value::Kind, LegacyJsonObject, LegacyJsonValue,
};

use crate::{DidEbsiDocument, DidEbsiError, DidEbsiErrorReason, DidEbsiRegistryOperation};

const PROTECTED_UPDATE_PROPERTIES: [&str; 8] = [
    "controller",
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
    "id",
];
const RELATIONSHIP_PROPERTIES: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

pub(crate) fn validate_transition(
    operation: DidEbsiRegistryOperation,
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    target: Option<&str>,
) -> Result<(), DidEbsiError> {
    if current.id() != proposed.id() {
        return Err(DidEbsiError::new(
            DidEbsiErrorReason::DocumentIdentifierMismatch,
        ));
    }
    let valid = match operation {
        DidEbsiRegistryOperation::RegisterDocument => false,
        DidEbsiRegistryOperation::UpdateDocument => PROTECTED_UPDATE_PROPERTIES
            .iter()
            .all(|name| property_equal(current, proposed, name)),
        DidEbsiRegistryOperation::AddController => {
            exact_set_change(current, proposed, "controller", target, true)
                && authority_properties_equal(current, proposed, "controller")
        }
        DidEbsiRegistryOperation::RevokeController => {
            exact_set_change(current, proposed, "controller", target, false)
                && authority_properties_equal(current, proposed, "controller")
        }
        DidEbsiRegistryOperation::AddVerificationMethod => {
            exact_method_change(current, proposed, target, true)
                && document_properties_equal_except(current, proposed, |property| {
                    property == "verificationMethod"
                })
        }
        DidEbsiRegistryOperation::AddVerificationRelationship => {
            exact_relationship_change(current, proposed, target, true)
        }
        DidEbsiRegistryOperation::RevokeVerificationRelationship => {
            exact_relationship_change(current, proposed, target, false)
        }
        DidEbsiRegistryOperation::RotateVerificationMethod => {
            rotated_exact_method(current, proposed, target)
        }
        DidEbsiRegistryOperation::ExpireVerificationMethod
        | DidEbsiRegistryOperation::RevokeVerificationMethod => {
            exact_method_change(current, proposed, target, false)
                && relationships_remove_target(current, proposed, target)
                && document_properties_equal_except(current, proposed, |property| {
                    property == "verificationMethod" || RELATIONSHIP_PROPERTIES.contains(&property)
                })
        }
        DidEbsiRegistryOperation::DeactivateKeys => proposed.is_effectively_deactivated(),
    };
    if valid {
        Ok(())
    } else {
        Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))
    }
}

fn property_equal(current: &DidEbsiDocument, proposed: &DidEbsiDocument, name: &str) -> bool {
    current.value.get(name) == proposed.value.get(name)
}

fn document_properties_equal_except(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    mutable: impl Fn(&str) -> bool,
) -> bool {
    // EBSI assigns base-document changes to a separate registry operation.
    // Check both documents so a key mutation cannot introduce a new property.
    let (Some(before), Some(after)) = (current.value.as_object(), proposed.value.as_object())
    else {
        return false;
    };
    before
        .members
        .iter()
        .chain(after.members.iter())
        .map(|m| m.name.as_str())
        .filter(|property| !mutable(property))
        .all(|property| property_equal(current, proposed, property))
}

fn authority_properties_equal(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    except: &str,
) -> bool {
    PROTECTED_UPDATE_PROPERTIES
        .iter()
        .filter(|name| **name != except)
        .all(|name| property_equal(current, proposed, name))
}

fn exact_set_change(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    property: &str,
    target: Option<&str>,
    added: bool,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    let Some(before) = string_set(current.value.get(property)) else {
        return false;
    };
    let Some(after) = string_set(proposed.value.get(property)) else {
        return false;
    };
    set_change_matches(&before, &after, target, added)
}

fn exact_method_change(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    target: Option<&str>,
    added: bool,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    let Some(before) = method_ids(&current.value) else {
        return false;
    };
    let Some(after) = method_ids(&proposed.value) else {
        return false;
    };
    set_change_matches(&before, &after, target, added)
        && non_target_methods_equal(current, proposed, target)
}

fn set_change_matches(
    before: &BTreeSet<&str>,
    after: &BTreeSet<&str>,
    target: &str,
    added: bool,
) -> bool {
    let Some(expected_larger_len) = (if added {
        before.len().checked_add(1)
    } else {
        after.len().checked_add(1)
    }) else {
        return false;
    };
    if added {
        !before.contains(target)
            && after.contains(target)
            && after.len() == expected_larger_len
            && before.is_subset(after)
    } else {
        before.contains(target)
            && !after.contains(target)
            && before.len() == expected_larger_len
            && after.is_subset(before)
    }
}

fn string_set(value: Option<&LegacyJsonValue>) -> Option<BTreeSet<&str>> {
    match value?.kind.as_ref() {
        Some(Kind::StringValue(value)) => Some(BTreeSet::from([value.as_str()])),
        Some(Kind::ArrayValue(values)) => {
            values.values.iter().map(LegacyJsonValue::as_str).collect()
        }
        _ => None,
    }
}

fn method_ids(value: &LegacyJsonValue) -> Option<BTreeSet<&str>> {
    value
        .get("verificationMethod")?
        .as_array()?
        .iter()
        .map(|method| method.as_object()?.get("id")?.as_str())
        .collect()
}

fn rotated_exact_method(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    target: Option<&str>,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    if method_ids(&current.value) != method_ids(&proposed.value)
        || !authority_properties_equal(current, proposed, "verificationMethod")
        || !non_target_methods_equal(current, proposed, target)
    {
        return false;
    }
    let Some(before) = current.verification_method(target) else {
        return false;
    };
    let Some(after) = proposed.verification_method(target) else {
        return false;
    };
    method_identity_equal(before, after) && before.get("publicKeyJwk") != after.get("publicKeyJwk")
}

fn non_target_methods_equal(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    target: &str,
) -> bool {
    let before = current
        .value
        .get("verificationMethod")
        .and_then(LegacyJsonValue::as_array)
        .unwrap_or_default();
    let after = proposed
        .value
        .get("verificationMethod")
        .and_then(LegacyJsonValue::as_array)
        .unwrap_or_default();

    before.iter().all(|method| {
        let Some(identifier) = method.get("id").and_then(LegacyJsonValue::as_str) else {
            return false;
        };
        identifier == target
            || after.iter().any(|candidate| {
                candidate.get("id").and_then(LegacyJsonValue::as_str) == Some(identifier)
                    && candidate == method
            })
    })
}

fn method_identity_equal(before: &LegacyJsonObject, after: &LegacyJsonObject) -> bool {
    ["id", "type", "controller"]
        .iter()
        .all(|name| before.get(name) == after.get(name))
}

fn exact_relationship_change(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    target: Option<&str>,
    added: bool,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    if !property_equal(current, proposed, "controller")
        || !property_equal(current, proposed, "verificationMethod")
    {
        return false;
    }
    let changed = RELATIONSHIP_PROPERTIES
        .iter()
        .filter(|name| !property_equal(current, proposed, name))
        .copied()
        .collect::<Vec<_>>();
    matches!(
        changed.as_slice(),
        [property] if exact_set_change(current, proposed, property, Some(target), added)
    )
}

fn relationships_remove_target(
    current: &DidEbsiDocument,
    proposed: &DidEbsiDocument,
    target: Option<&str>,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    RELATIONSHIP_PROPERTIES.iter().all(|name| {
        let (Some(mut before), Some(after)) = (
            relationship_entries(current.value.get(name)),
            relationship_entries(proposed.value.get(name)),
        ) else {
            return false;
        };
        before.remove(target);
        before == after
    })
}

fn relationship_entries(
    value: Option<&LegacyJsonValue>,
) -> Option<BTreeMap<&str, &LegacyJsonValue>> {
    // A relationship can embed a verification method. Preserve that whole
    // object alongside ordinary references when another method is removed.
    let entries = match value {
        Some(value) => value.as_array()?,
        None => &[],
    };
    entries
        .iter()
        .map(|entry| {
            let identifier = entry
                .as_str()
                .or_else(|| entry.get("id").and_then(LegacyJsonValue::as_str))?;
            Some((identifier, entry))
        })
        .collect()
}
