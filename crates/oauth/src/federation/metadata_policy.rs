// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    AppliedFederationMetadataPolicy, ApplyFederationMetadataPolicy,
};
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::jwt::encode_bounded_json;
use crate::sensitive::zeroize_json_value;
use crate::validation::MAX_JSON_BYTES;

mod operators;
use operators::Operators;

const MAX_POLICY_DOCUMENTS: usize = 16;
const MAX_POLICY_INPUT_BYTES: usize = 256 * 1024;
const MAX_POLICY_MEMBERS: usize = 256;

/// Stable OpenID Federation metadata policy failure classes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FederationPolicyReason {
    /// A document or a parameter has an invalid JSON shape.
    InvalidDocument,
    /// The policy declares a critical extension operator that is unsupported.
    UnsupportedCriticalOperator,
    /// An operator has a value of the wrong type.
    InvalidOperatorValue,
    /// The local or accumulated policy contains incompatible operators or values.
    ConflictingPolicy,
    /// The effective parameter violates the accumulated policy.
    PolicyNotSatisfied,
    /// The request, an operator set, or the resulting document exceeds its bound.
    ResourceLimit,
}

/// Error applying metadata policy to an entity.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("OpenID Federation metadata policy failed ({reason:?})")]
pub struct FederationPolicyError {
    /// Stable failure class without metadata values or entity identifiers.
    pub reason: FederationPolicyReason,
}

type PolicyResult<T> = Result<T, FederationPolicyError>;

impl From<FederationPolicyReason> for FederationPolicyError {
    fn from(reason: FederationPolicyReason) -> Self {
        Self { reason }
    }
}

use FederationPolicyReason as Reason;

type ResolvedPolicy<'a> = BTreeMap<&'a str, BTreeMap<&'a str, Operators<'a>>>;

/// Apply OpenID Federation 1.0 §6.1 metadata policy in anchor-to-leaf order.
///
/// Supply claims from authenticated statements. This command evaluates policy
/// and returns the resulting metadata for entity-type validation by the caller.
pub fn apply_metadata_policy(
    request: &ApplyFederationMetadataPolicy,
) -> PolicyResult<AppliedFederationMetadataPolicy> {
    apply_metadata_policy_for_roles(request, |_| true)
}

pub(super) fn apply_metadata_policy_for_roles(
    request: &ApplyFederationMetadataPolicy,
    role_permitted: impl Fn(&str) -> bool,
) -> PolicyResult<AppliedFederationMetadataPolicy> {
    validate_budget(request)?;
    // The standard operators cannot be declared critical, and this profile
    // has no extension operators. Even an unused critical declaration fails.
    for claim in &request.critical_operator_claims {
        if claim.operator_names.is_empty()
            || claim
                .operator_names
                .iter()
                .any(|name| name.as_ref().is_empty() || Operators::is_standard(name.as_ref()))
        {
            return Err(Reason::InvalidDocument.into());
        }
    }
    if !request.critical_operator_claims.is_empty() {
        return Err(Reason::UnsupportedCriticalOperator.into());
    }

    let documents = request
        .superior_metadata_policy_json
        .iter()
        .map(|bytes| parse_document(bytes.as_slice()))
        .collect::<PolicyResult<Vec<_>>>()?;
    let policy = resolve_policy(&documents)?;
    let mut metadata = parse_document(request.entity_metadata_json.as_slice())?;
    validate_metadata(&metadata.0)?;
    if let Some(bytes) = &request.immediate_superior_metadata_json {
        let superior_metadata = parse_document(bytes.as_slice())?;
        validate_metadata(&superior_metadata.0)?;
        apply_overrides(object_mut(&mut metadata.0)?, object(&superior_metadata.0)?)?;
    }
    let metadata_by_role = object_mut(&mut metadata.0)?;
    let removed_roles = Zeroizing::new(
        metadata_by_role
            .keys()
            .filter(|role| !role_permitted(role))
            .cloned()
            .collect::<Vec<_>>(),
    );
    for role in removed_roles.iter() {
        if let Some((mut name, mut value)) = metadata_by_role.remove_entry(role) {
            name.zeroize();
            zeroize_json_value(&mut value);
        }
    }
    apply_resolved_policy(metadata_by_role, policy)?;

    let mut bytes =
        encode_bounded_json(&metadata.0, MAX_JSON_BYTES).map_err(|_| Reason::ResourceLimit)?;
    Ok(AppliedFederationMetadataPolicy::default().with_metadata_json(core::mem::take(&mut *bytes)))
}

fn validate_budget(request: &ApplyFederationMetadataPolicy) -> PolicyResult<()> {
    if request.superior_metadata_policy_json.len() > MAX_POLICY_DOCUMENTS
        || request.critical_operator_claims.len() > MAX_POLICY_DOCUMENTS
    {
        return Err(Reason::ResourceLimit.into());
    }
    let mut total = 0usize;
    for length in core::iter::once(request.entity_metadata_json.len())
        .chain(
            request
                .immediate_superior_metadata_json
                .iter()
                .map(|value| value.len()),
        )
        .chain(
            request
                .superior_metadata_policy_json
                .iter()
                .map(|value| value.len()),
        )
    {
        if length > MAX_JSON_BYTES {
            return Err(Reason::ResourceLimit.into());
        }
        total = total.checked_add(length).ok_or(Reason::ResourceLimit)?;
    }
    for claim in &request.critical_operator_claims {
        if claim.operator_names.len() > MAX_POLICY_MEMBERS {
            return Err(Reason::ResourceLimit.into());
        }
        for name in &claim.operator_names {
            total = total
                .checked_add(name.as_ref().len())
                .ok_or(Reason::ResourceLimit)?;
        }
    }
    if total > MAX_POLICY_INPUT_BYTES {
        return Err(Reason::ResourceLimit.into());
    }
    Ok(())
}

fn parse_document(bytes: &[u8]) -> PolicyResult<Json> {
    let value =
        Json(reallyme_codec::json::from_slice(bytes, None).map_err(|_| Reason::InvalidDocument)?);
    object(&value.0)?;
    Ok(value)
}

fn resolve_policy(documents: &[Json]) -> PolicyResult<ResolvedPolicy<'_>> {
    let mut policy = ResolvedPolicy::new();
    for document in documents {
        for (role, entity_policy) in nonempty_object(&document.0)? {
            nonempty_name(role)?;
            let parameters = policy.entry(role.as_str()).or_default();
            for (parameter, operators) in nonempty_object(entity_policy)? {
                nonempty_name(parameter)?;
                let scope = is_scope(role, parameter);
                let current = Operators::parse(nonempty_object(operators)?, scope)?;
                parameters
                    .entry(parameter.as_str())
                    .or_default()
                    .merge(current)?;
                if parameters.len() > MAX_POLICY_MEMBERS {
                    return Err(Reason::ResourceLimit.into());
                }
            }
            if policy.len() > MAX_POLICY_MEMBERS {
                return Err(Reason::ResourceLimit.into());
            }
        }
    }
    Ok(policy)
}

pub(super) fn validate_metadata(metadata: &Value) -> PolicyResult<()> {
    for (role, parameters) in object(metadata)? {
        nonempty_name(role)?;
        for (name, value) in object(parameters)? {
            nonempty_name(name)?;
            if value.is_null() {
                return Err(Reason::InvalidDocument.into());
            }
        }
    }
    Ok(())
}

fn nonempty_name(name: &str) -> PolicyResult<()> {
    if name.is_empty() {
        return Err(Reason::InvalidDocument.into());
    }
    Ok(())
}

fn apply_overrides(
    metadata: &mut Map<String, Value>,
    overrides: &Map<String, Value>,
) -> PolicyResult<()> {
    for (role, parameters) in overrides {
        let Some(entity) = metadata.get_mut(role) else {
            continue;
        };
        let entity = object_mut(entity)?;
        for (name, value) in object(parameters)? {
            put_parameter(entity, name, value.clone())?;
        }
    }
    Ok(())
}

fn apply_resolved_policy(
    metadata: &mut Map<String, Value>,
    policy: ResolvedPolicy<'_>,
) -> PolicyResult<()> {
    for (role, parameters) in policy {
        let Some(entity) = metadata.get_mut(role) else {
            continue;
        };
        let entity = object_mut(entity)?;
        for (name, operators) in parameters {
            let existing = entity.remove_entry(name).map(|(mut name, value)| {
                name.zeroize();
                Json(value)
            });
            if let Some(parameter) = operators.apply(existing, is_scope(role, name))? {
                put_parameter(entity, name, parameter.take())?;
            }
        }
    }
    Ok(())
}

fn is_scope(role: &str, name: &str) -> bool {
    matches!(role, "openid_relying_party" | "oauth_client") && name == "scope"
}

fn put_parameter(
    parameters: &mut Map<String, Value>,
    name: &str,
    value: Value,
) -> PolicyResult<()> {
    let value = Json(value);
    if let Some(old) = parameters.get_mut(name) {
        zeroize_json_value(old);
        *old = value.take();
    } else {
        if parameters.len() == MAX_POLICY_MEMBERS {
            return Err(Reason::ResourceLimit.into());
        }
        parameters.insert(name.to_owned(), value.take());
    }
    Ok(())
}

fn nonempty_object(value: &Value) -> PolicyResult<&Map<String, Value>> {
    let members = object(value)?;
    if members.is_empty() {
        return Err(Reason::InvalidDocument.into());
    }
    Ok(members)
}

fn object(value: &Value) -> PolicyResult<&Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| Reason::InvalidDocument.into())
}

fn object_mut(value: &mut Value) -> PolicyResult<&mut Map<String, Value>> {
    value
        .as_object_mut()
        .ok_or_else(|| Reason::InvalidDocument.into())
}

pub(super) struct Json(pub(super) Value);

impl Json {
    fn take(mut self) -> Value {
        core::mem::take(&mut self.0)
    }
}

impl Drop for Json {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

impl ZeroizeOnDrop for Json {}

#[cfg(test)]
#[path = "metadata_policy/metadata_policy_tests.rs"]
mod tests;
