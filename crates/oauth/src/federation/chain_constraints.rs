// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue as Value;
use url::Host;

use super::validate_trust_chain::{invalid, verification_failed, Statement};
use crate::guard_parsed_url::ParsedUrlOwner;
use crate::OauthResult;

const FEDERATION_ENTITY: &str = "federation_entity";
const MAX_CONSTRAINT_VALUES: usize = 32;

pub(super) fn audit_constraint_shapes(claims: &Value) -> OauthResult<()> {
    let Some(wire) = claims.get("constraints") else {
        return Ok(());
    };
    let wire = wire.as_object().ok_or_else(invalid)?;
    if wire.contains_key("maxPathLength") || wire.contains_key("namingConstraints") {
        return Err(invalid());
    }
    if let Some(length) = wire.get("max_path_length") {
        length.as_u64().ok_or_else(invalid)?;
    }
    if let Some(naming) = wire.get("naming_constraints") {
        let naming = naming.as_object().ok_or_else(invalid)?;
        for member in ["permitted", "excluded"] {
            if let Some(value) = naming.get(member) {
                let values = value.as_array().ok_or_else(invalid)?;
                if values.is_empty() || values.len() > MAX_CONSTRAINT_VALUES {
                    return Err(invalid());
                }
                for entry in values {
                    validate_name_constraint(entry.as_str().ok_or_else(invalid)?)?;
                }
            }
        }
    }
    if let Some(types) = wire.get("allowed_entity_types") {
        let types = types.as_array().ok_or_else(invalid)?;
        if types.len() > MAX_CONSTRAINT_VALUES {
            return Err(invalid());
        }
        let mut seen = BTreeSet::new();
        for entry in types {
            let entry = entry.as_str().ok_or_else(invalid)?;
            if entry.is_empty() || entry == FEDERATION_ENTITY || !seen.insert(entry) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

pub(super) fn check_constraints(subordinates: &[Statement<'_>]) -> OauthResult<()> {
    for (intermediates, statement) in subordinates.iter().enumerate() {
        let Some(constraints) = statement.claims.constraints.as_option() else {
            continue;
        };
        if constraints
            .max_path_length
            .is_some_and(|limit| usize::try_from(limit).map_or(true, |limit| intermediates > limit))
        {
            return Err(verification_failed());
        }
        if let Some(naming) = constraints.naming_constraints.as_option() {
            let through_constrained_subject =
                subordinates.get(..=intermediates).ok_or_else(invalid)?;
            for subordinate in through_constrained_subject {
                let owner = ParsedUrlOwner::parse(subordinate.claims.sub.as_ref())?;
                let host = match owner.as_url()?.host() {
                    Some(Host::Domain(host)) => host,
                    _ => return Err(verification_failed()),
                };
                if naming
                    .excluded
                    .iter()
                    .any(|entry| matches_domain(host, entry))
                    || (!naming.permitted.is_empty()
                        && !naming
                            .permitted
                            .iter()
                            .any(|entry| matches_domain(host, entry)))
                {
                    return Err(verification_failed());
                }
            }
        }
    }
    Ok(())
}

pub(super) fn permits_entity_type(subordinates: &[Statement<'_>], role: &str) -> bool {
    role == FEDERATION_ENTITY
        || subordinates.iter().all(|statement| {
            statement
                .wire
                .0
                .get("constraints")
                .and_then(|constraints| constraints.get("allowed_entity_types"))
                .and_then(Value::as_array)
                .is_none_or(|types| types.iter().any(|entry| entry.as_str() == Some(role)))
        })
}

fn validate_name_constraint(constraint: &str) -> OauthResult<()> {
    let name = constraint.strip_prefix('.').unwrap_or(constraint);
    if name.len() > 253
        || !name.contains('.')
        || name.parse::<std::net::IpAddr>().is_ok()
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn matches_domain(host: &str, constraint: &str) -> bool {
    if constraint.starts_with('.') {
        host.len()
            .checked_sub(constraint.len())
            .and_then(|offset| host.get(offset..))
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(constraint))
    } else {
        host.eq_ignore_ascii_case(constraint)
    }
}
