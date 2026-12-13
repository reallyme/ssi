// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use reallyme_jose::api::contract::{JoseJwsInspectRequest, JoseJwsVerifyWithProviderRequest};
use reallyme_jose::jws::{inspect_compact_jws, verify_compact_jws_with_provider};
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    ApplyFederationMetadataPolicy, EntityConfigurationHeader, FederationSigningJwkSet,
    FederationStatementClaims, ValidateFederationTrustChain, ValidatedFederationTrustChain,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::jwt::encode_bounded_json;
use crate::strict_json::validate_strict_json;
use crate::validation::{validate_asymmetric_jose_alg, validate_token, MAX_JSON_BYTES};
use crate::{OauthError, OauthResult, Reason};

use super::chain_constraints::{audit_constraint_shapes, check_constraints, permits_entity_type};
use super::metadata_policy::{apply_metadata_policy_for_roles, validate_metadata, Json};
use super::statement_keys::{validate_key_set, verify_signature};
use super::{validate_entity_identifier, ENTITY_STATEMENT_TYPE};

const MAX_STATEMENTS: usize = 14;
const MAX_AUTHORITY_HINTS: usize = 32;
const MAX_CHAIN_BYTES: usize = 1024 * 1024;
const LAST_SUPPORTED_NUMERIC_DATE: f64 = 253_402_300_799.0;

pub(super) struct Statement<'a> {
    compact: &'a str,
    header: EntityConfigurationHeader,
    pub(super) claims: FederationStatementClaims,
    pub(super) wire: Json,
}

/// Authenticate an ordered OpenID Federation trust chain under configured anchor keys.
///
/// Verifies signatures using the immediate superior's authenticated JWK Set and
/// applies chain constraints and metadata policy. The caller still validates
/// resolved metadata for the protocol and entity type it intends to use.
pub fn validate_trust_chain(
    request: &ValidateFederationTrustChain,
) -> OauthResult<ValidatedFederationTrustChain> {
    let candidate = request.candidate.as_option().ok_or_else(invalid)?;
    let subject = request.subject_entity_id.as_ref();
    let anchor_id = request.trust_anchor_entity_id.as_ref();
    validate_entity_identifier(subject)?;
    validate_entity_identifier(anchor_id)?;
    if candidate.trust_anchor_entity_id != request.trust_anchor_entity_id
        || !valid_numeric_date(request.evaluated_at)
    {
        return Err(invalid());
    }
    if candidate.statements.is_empty()
        || candidate.statements.len() > MAX_STATEMENTS
        || candidate.trust_anchor_entity_id.len() > MAX_JSON_BYTES
        || candidate
            .statements
            .iter()
            .try_fold(request.trust_anchor_jwks_json.len(), |sum, token| {
                sum.checked_add(token.len())
            })
            .is_none_or(|total| total > MAX_CHAIN_BYTES)
    {
        return Err(invalid());
    }

    let pinned = parse_anchor_keys(request.trust_anchor_jwks_json.as_slice())?;

    let statements = candidate
        .statements
        .iter()
        .map(|token| Statement::parse(token.as_slice(), request.evaluated_at))
        .collect::<OauthResult<Vec<_>>>()?;
    let (leaf, rest) = statements.split_first().ok_or_else(invalid)?;
    let (anchor, subordinates) = rest.split_last().unwrap_or((leaf, &[]));
    if leaf.claims.iss.as_ref() != subject
        || leaf.claims.sub.as_ref() != subject
        || anchor.claims.iss.as_ref() != anchor_id
        || anchor.claims.sub.as_ref() != anchor_id
        || (rest.len() == 1)
    {
        return Err(invalid());
    }

    check_links(leaf, subordinates, anchor)?;
    check_constraints(subordinates)?;
    authenticate(leaf, subordinates, anchor, &pinned)?;
    let metadata = resolve_metadata(leaf, subordinates)?;
    let valid_until = statements
        .iter()
        .map(|statement| statement.claims.exp)
        .fold(leaf.claims.exp, f64::min);
    Ok(ValidatedFederationTrustChain::default()
        .with_subject_entity_id(request.subject_entity_id.clone())
        .with_trust_anchor_entity_id(request.trust_anchor_entity_id.clone())
        .with_valid_until(valid_until)
        .with_resolved_metadata_json(metadata))
}

impl<'a> Statement<'a> {
    pub(super) fn parse(bytes: &'a [u8], now: f64) -> OauthResult<Self> {
        let compact = core::str::from_utf8(bytes).map_err(|_| invalid())?;
        let inspected = inspect_compact_jws(&jws_input(compact)?)?;
        let header =
            project::<EntityConfigurationHeader>(inspected.protected_header_json.as_slice())?;
        if header.typ.as_ref() != ENTITY_STATEMENT_TYPE || inspected.signature.is_empty() {
            return Err(invalid());
        }
        validate_token(header.kid.as_ref())?;
        validate_asymmetric_jose_alg(header.alg.as_ref())?;
        let payload = inspected.payload.as_slice();
        let wire = parse_wire_json(payload)?;
        let claims = project::<FederationStatementClaims>(payload)?;
        validate_claims(&claims, &wire.0, now)?;
        Ok(Self {
            compact,
            header,
            claims,
            wire,
        })
    }

    pub(super) fn verify(
        &self,
        keys: &FederationSigningJwkSet,
        endorsing_keys: Option<&FederationSigningJwkSet>,
    ) -> OauthResult<()> {
        let request =
            JoseJwsVerifyWithProviderRequest::default().with_input(jws_input(self.compact)?);
        verify_compact_jws_with_provider(&request, |algorithm, input, inspected| {
            verify_signature(
                algorithm,
                &self.header,
                keys,
                endorsing_keys,
                input,
                &inspected.signature,
            )
        })?;
        Ok(())
    }

    pub(super) fn keys(&self) -> OauthResult<&FederationSigningJwkSet> {
        self.claims.jwks.as_option().ok_or_else(invalid)
    }
}

fn validate_claims(claims: &FederationStatementClaims, wire: &Value, now: f64) -> OauthResult<()> {
    let fields = wire.as_object().ok_or_else(invalid)?;
    let issuer = claims.iss.as_ref();
    let subject = claims.sub.as_ref();
    validate_entity_identifier(issuer)?;
    validate_entity_identifier(subject)?;
    if fields.get("iat").and_then(Value::as_f64) != Some(claims.iat)
        || fields.get("exp").and_then(Value::as_f64) != Some(claims.exp)
        || !valid_numeric_date(claims.iat)
        || !valid_numeric_date(claims.exp)
        || fields.contains_key("crit")
        || fields.contains_key("aud")
        || fields.contains_key("trust_anchor")
        || fields.contains_key("authorityHints")
        || fields.contains_key("trustAnchorHints")
    {
        return Err(invalid());
    }
    if claims.iat >= now || claims.exp <= now {
        return Err(verification_failed());
    }
    validate_key_set(
        claims.jwks.as_option().ok_or_else(invalid)?,
        fields.get("jwks").ok_or_else(invalid)?,
    )?;
    if let Some(metadata) = fields.get("metadata") {
        validate_metadata(metadata).map_err(|_| invalid())?;
    }
    if issuer == subject {
        if [
            "constraints",
            "metadata_policy",
            "metadata_policy_crit",
            "source_endpoint",
        ]
        .iter()
        .any(|member| fields.contains_key(*member))
        {
            return Err(invalid());
        }
        validate_hints(fields, "authority_hints", subject)?;
        validate_hints(fields, "trust_anchor_hints", subject)?;
    } else {
        if [
            "authority_hints",
            "trust_anchor_hints",
            "metadata_policy_crit",
        ]
        .iter()
        .any(|member| fields.contains_key(*member))
        {
            return Err(invalid());
        }
        if let Some(endpoint) = fields.get("source_endpoint") {
            crate::validation::validate_public_https_url(endpoint.as_str().ok_or_else(invalid)?)?;
        }
        audit_constraint_shapes(wire)?;
    }
    Ok(())
}

fn validate_hints(fields: &Map<String, Value>, member: &str, subject: &str) -> OauthResult<()> {
    let Some(hints) = fields.get(member) else {
        return Ok(());
    };
    let hints = hints.as_array().ok_or_else(invalid)?;
    if hints.is_empty() || hints.len() > MAX_AUTHORITY_HINTS {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for hint in hints {
        let hint = hint.as_str().ok_or_else(invalid)?;
        validate_entity_identifier(hint)?;
        if hint == subject || !seen.insert(hint) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn check_links(
    leaf: &Statement<'_>,
    subordinates: &[Statement<'_>],
    anchor: &Statement<'_>,
) -> OauthResult<()> {
    let mut prior_issuer = leaf.claims.iss.as_ref();
    let mut subjects = BTreeSet::new();
    for statement in subordinates {
        if statement.claims.sub.as_ref() != prior_issuer
            || !subjects.insert(statement.claims.sub.as_ref())
        {
            return Err(invalid());
        }
        prior_issuer = statement.claims.iss.as_ref();
    }
    if prior_issuer != anchor.claims.sub.as_ref() || subjects.contains(prior_issuer) {
        return Err(invalid());
    }
    if let Some(first) = subordinates.first() {
        if !leaf.claims.authority_hints.contains(&first.claims.iss) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn authenticate(
    leaf: &Statement<'_>,
    subordinates: &[Statement<'_>],
    anchor: &Statement<'_>,
    pinned: &FederationSigningJwkSet,
) -> OauthResult<()> {
    let advertised_anchor = anchor.keys()?;
    anchor.verify(pinned, Some(advertised_anchor))?;
    if let Some((last, remaining)) = subordinates.split_last() {
        last.verify(pinned, Some(advertised_anchor))?;
        let mut superior = last;
        for subordinate in remaining.iter().rev() {
            subordinate.verify(superior.keys()?, None)?;
            superior = subordinate;
        }
        // The subject's configuration and the statement by its immediate
        // superior must authorize the same protected key identifier and bytes.
        leaf.verify(leaf.keys()?, Some(superior.keys()?))?;
    }
    Ok(())
}

fn resolve_metadata(
    leaf: &Statement<'_>,
    subordinates: &[Statement<'_>],
) -> OauthResult<reallyme_ssi_proto::GuardedBytes> {
    let empty_document = b"{}";
    let metadata = leaf
        .wire
        .0
        .get("metadata")
        .map(encode_document)
        .transpose()?;
    let mut request = ApplyFederationMetadataPolicy::default()
        .with_entity_metadata_json(metadata.unwrap_or_else(|| empty_document.to_vec().into()));
    if let Some(metadata) = subordinates
        .first()
        .and_then(|statement| statement.wire.0.get("metadata"))
    {
        request.immediate_superior_metadata_json = Some(encode_document(metadata)?);
    }
    for statement in subordinates.iter().rev() {
        if let Some(policy) = statement.wire.0.get("metadata_policy") {
            request
                .superior_metadata_policy_json
                .push(encode_document(policy)?);
        }
    }
    apply_metadata_policy_for_roles(&request, |role| permits_entity_type(subordinates, role))
        .map(|mut result| core::mem::take(&mut result.metadata_json))
        .map_err(|_| invalid())
}

fn encode_document(value: &Value) -> OauthResult<reallyme_ssi_proto::GuardedBytes> {
    let mut bytes = encode_bounded_json(value, MAX_JSON_BYTES)?;
    Ok(core::mem::take(&mut *bytes).into())
}

pub(super) fn parse_anchor_keys(bytes: &[u8]) -> OauthResult<FederationSigningJwkSet> {
    let wire = parse_wire_json(bytes)?;
    let keys = project::<FederationSigningJwkSet>(bytes)?;
    validate_key_set(&keys, &wire.0)?;
    Ok(keys)
}

fn parse_wire_json(bytes: &[u8]) -> OauthResult<Json> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(invalid());
    }
    let wire = reallyme_codec::json::from_slice(bytes, None).map_err(|_| invalid())?;
    Ok(Json(wire))
}

fn project<T: DeserializeOwned>(bytes: &[u8]) -> OauthResult<T> {
    validate_strict_json(bytes)?;
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn jws_input(compact: &str) -> OauthResult<JoseJwsInspectRequest> {
    let limit = u32::try_from(MAX_JSON_BYTES).map_err(|_| invalid())?;
    Ok(JoseJwsInspectRequest::default()
        .with_compact(compact.to_owned())
        .with_max_compact_bytes(limit))
}

pub(super) fn valid_numeric_date(value: f64) -> bool {
    (0.0..=LAST_SUPPORTED_NUMERIC_DATE).contains(&value)
}

pub(super) fn invalid() -> OauthError {
    OauthError::new(Reason::InvalidMetadata)
}

pub(super) fn verification_failed() -> OauthError {
    OauthError::new(Reason::VerificationFailed)
}

#[cfg(test)]
#[path = "validate_trust_chain_tests.rs"]
pub(super) mod tests;
