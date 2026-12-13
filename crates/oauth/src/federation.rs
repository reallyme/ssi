// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::num::NonZeroU16;

use iri_string::types::UriStr;
use reallyme_jose::api::contract::JoseJwsInspectRequest;
use reallyme_jose::jws::inspect_compact_jws;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    EntityConfigurationHeader, EntityConfigurationIdentifiers, FetchFederationEntityConfiguration,
    ReceivedFederationEntityConfiguration,
};
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::guard_parsed_url::ParsedUrlOwner;
use crate::metadata::transport::{fetch_bound_metadata, MetadataMediaType};
use crate::strict_json::validate_strict_json;
use crate::validation::{
    validate_asymmetric_jose_alg, validate_issuer_identifier, validate_token, MAX_JSON_BYTES,
};
use crate::{MetadataAddressPolicy, MetadataFetcher, OauthError, OauthResult, Reason};

const WELL_KNOWN_SUFFIX: &str = "/.well-known/openid-federation";
const ENTITY_STATEMENT_TYPE: &str = "entity-statement+jwt";

/// Retrieves the exact OpenID Federation entity configuration over bound HTTPS.
///
/// The transport must use GET, the approved destination and the supplied
/// Accept media type. This operation checks the response type and entity
/// identifiers. The resulting token still needs entity-statement signature
/// and federation trust-chain validation before its claims can be used.
pub fn fetch_entity_configuration(
    fetcher: &dyn MetadataFetcher,
    request: &FetchFederationEntityConfiguration,
) -> OauthResult<ReceivedFederationEntityConfiguration> {
    let entity_id = request.entity_id.as_ref();
    let endpoint = configuration_endpoint(entity_id)?;
    let mut bytes = fetch_bound_metadata(
        fetcher,
        endpoint,
        MetadataAddressPolicy::PublicInternet,
        MetadataMediaType::EntityStatement,
    )?;
    admit_entity_configuration(bytes.as_slice(), entity_id)?;

    Ok(ReceivedFederationEntityConfiguration::default()
        .with_entity_id(request.entity_id.clone())
        .with_configuration_jwt(core::mem::take(&mut *bytes)))
}

fn validate_entity_identifier(entity_id: &str) -> OauthResult<()> {
    validate_issuer_identifier(entity_id)?;
    let invalid = || OauthError::new(Reason::InvalidUrl);
    let uri = UriStr::new(entity_id).map_err(|_| invalid())?;
    let authority = uri.authority_components().ok_or_else(invalid)?;
    if !uri.scheme_str().eq_ignore_ascii_case("https")
        || authority.host().is_empty()
        || authority.userinfo().is_some()
        || authority
            .port()
            .is_some_and(|port| port.parse::<NonZeroU16>().is_err())
        || uri.query_str().is_some()
        || uri.fragment_str().is_some()
    {
        return Err(invalid());
    }
    let original_path = uri.path_str();
    let parsed_owner = ParsedUrlOwner::parse(entity_id)?;
    let parsed = parsed_owner.as_url()?;
    // Do not silently fetch a different entity path through URL-parser
    // normalization of dot segments or non-canonical encodings.
    if parsed.path() != original_path && !(original_path.is_empty() && parsed.path() == "/") {
        return Err(invalid());
    }

    Ok(())
}

fn configuration_endpoint(entity_id: &str) -> OauthResult<Zeroizing<String>> {
    validate_entity_identifier(entity_id)?;
    let invalid = || OauthError::new(Reason::InvalidUrl);
    let base = entity_id.strip_suffix('/').unwrap_or(entity_id);
    let capacity = base
        .len()
        .checked_add(WELL_KNOWN_SUFFIX.len())
        .ok_or_else(invalid)?;
    let mut endpoint = Zeroizing::new(String::with_capacity(capacity));
    endpoint.push_str(base);
    endpoint.push_str(WELL_KNOWN_SUFFIX);
    Ok(endpoint)
}

fn admit_entity_configuration(bytes: &[u8], entity_id: &str) -> OauthResult<()> {
    let identifiers: EntityConfigurationIdentifiers = decode_entity_statement(bytes)?;
    if identifiers.iss.as_ref() != entity_id || identifiers.sub.as_ref() != entity_id {
        return Err(OauthError::new(Reason::InvalidMetadata));
    }
    Ok(())
}

fn decode_entity_statement<T: DeserializeOwned>(bytes: &[u8]) -> OauthResult<T> {
    let invalid = || OauthError::new(Reason::InvalidMetadata);
    let compact = core::str::from_utf8(bytes).map_err(|_| invalid())?;
    let limit = u32::try_from(MAX_JSON_BYTES).map_err(|_| invalid())?;
    let inspected = inspect_compact_jws(
        &JoseJwsInspectRequest::default()
            .with_compact(compact.to_owned())
            .with_max_compact_bytes(limit),
    )?;
    if inspected.signature.is_empty() {
        return Err(invalid());
    }

    let header_bytes = inspected.protected_header_json.as_slice();
    let payload_bytes = inspected.payload.as_slice();
    validate_strict_json(header_bytes)?;
    validate_strict_json(payload_bytes)?;
    let header: EntityConfigurationHeader =
        serde_json::from_slice(header_bytes).map_err(|_| invalid())?;
    if header.typ.as_ref() != ENTITY_STATEMENT_TYPE {
        return Err(invalid());
    }
    validate_asymmetric_jose_alg(header.alg.as_ref())?;
    validate_token(header.kid.as_ref())?;
    serde_json::from_slice(payload_bytes).map_err(|_| invalid())
}

#[cfg(test)]
#[path = "federation_tests.rs"]
mod tests;

mod build_trust_chains;
pub use build_trust_chains::build_trust_chains;

mod fetch_subordinate;
pub use fetch_subordinate::fetch_subordinate_statement;

mod query_endpoint;

mod list_subordinates;
pub use list_subordinates::list_subordinates;

mod map_error_to_proto;
mod metadata_policy;
pub use metadata_policy::{apply_metadata_policy, FederationPolicyError, FederationPolicyReason};

mod chain_constraints;
mod statement_keys;
mod validate_trust_chain;
pub use validate_trust_chain::validate_trust_chain;

mod resolve_entity;
pub use resolve_entity::resolve_entity;

/// Administrative mutations and authenticated publication of one Federation authority.
pub mod registry;
