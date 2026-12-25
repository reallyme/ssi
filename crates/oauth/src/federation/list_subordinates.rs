// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    ListFederationSubordinates, ListedFederationSubordinates,
};
use reallyme_ssi_proto::GuardedJsonString;
use zeroize::Zeroizing;

use crate::metadata::transport::{fetch_bound_metadata, MetadataMediaType};
use crate::validation::validate_token;
use crate::{MetadataAddressPolicy, MetadataFetcher, OauthError, OauthResult, Reason};

use super::{
    query_endpoint::{append_pair, append_query, query_separator},
    validate_entity_identifier,
};

const MAX_LISTED_ENTITIES: u64 = 1_024;
const MAX_ENTITY_TYPE_FILTERS: usize = 32;
// Includes the fixed field names, separators, and both optional booleans.
const MAX_QUERY_FILTER_OVERHEAD: usize = 640;

include!("generated/list_subordinates_methods_api.rs");

fn list_subordinates_impl(
    fetcher: &dyn MetadataFetcher,
    request: &ListFederationSubordinates,
) -> OauthResult<ListedFederationSubordinates> {
    let endpoint = list_endpoint(request)?;
    let body = fetch_bound_metadata(
        fetcher,
        endpoint,
        MetadataAddressPolicy::PublicInternet,
        MetadataMediaType::Json,
    )?;
    let limits = reallyme_codec::json::CodecJsonLimits::default()
        .with_container_entries(MAX_LISTED_ENTITIES);
    let decoded = reallyme_codec::json::decode(body.as_slice(), Some(&limits))
        .map_err(|_| OauthError::new(Reason::InvalidMetadata))?;
    let guarded = reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::try_from(&decoded)
        .map_err(|_| OauthError::new(Reason::InvalidMetadata))?;
    let values = guarded
        .as_array()
        .ok_or_else(|| OauthError::new(Reason::InvalidMetadata))?;
    let mut entity_ids = Vec::<GuardedJsonString>::new();
    entity_ids
        .try_reserve_exact(values.len())
        .map_err(|_| OauthError::new(Reason::InvalidMetadata))?;
    let mut seen = BTreeSet::new();
    for entity in values {
        let id = entity
            .as_str()
            .ok_or_else(|| OauthError::new(Reason::InvalidMetadata))?;
        validate_entity_identifier(id).map_err(|_| OauthError::new(Reason::InvalidMetadata))?;
        if !seen.insert(id) {
            return Err(OauthError::new(Reason::InvalidMetadata));
        }
        entity_ids.push(id.into());
    }
    Ok(ListedFederationSubordinates::default().with_entity_ids(entity_ids))
}

fn list_endpoint(request: &ListFederationSubordinates) -> OauthResult<Zeroizing<String>> {
    let endpoint: &str = request.list_endpoint.as_ref();
    let separator = query_separator(
        endpoint,
        &[
            "entity_type",
            "trust_marked",
            "trust_mark_type",
            "intermediate",
        ],
    )?;
    if request.entity_types.len() > MAX_ENTITY_TYPE_FILTERS {
        return Err(OauthError::new(Reason::InvalidString));
    }
    let mut capacity = MAX_QUERY_FILTER_OVERHEAD;
    let mut types = BTreeSet::new();
    for filter in &request.entity_types {
        let filter: &str = filter.as_ref();
        if !types.insert(filter) {
            return Err(OauthError::new(Reason::InvalidString));
        }
    }
    for filter in request
        .entity_types
        .iter()
        .chain(request.trust_mark_type.iter())
    {
        let filter: &str = filter.as_ref();
        validate_token(filter)?;
        capacity = filter
            .len()
            .checked_mul(3)
            .and_then(|encoded| capacity.checked_add(encoded))
            .ok_or_else(|| OauthError::new(Reason::InvalidUrl))?;
    }

    // Form encoding needs at most three bytes per serialized input byte.
    // Reserve once so no partially serialized query allocation is left behind.
    let mut query = Zeroizing::new(String::new());
    query
        .try_reserve_exact(capacity)
        .map_err(|_| crate::error::OauthError::new(crate::error::Reason::InvalidUrl))?;
    for value in &request.entity_types {
        append_pair(&mut query, "entity_type", value.as_ref())?;
    }
    if let Some(value) = request.trust_marked {
        append_pair(
            &mut query,
            "trust_marked",
            if value { "true" } else { "false" },
        )?;
    }
    if let Some(value) = &request.trust_mark_type {
        append_pair(&mut query, "trust_mark_type", value.as_ref())?;
    }
    if let Some(value) = request.intermediate {
        append_pair(
            &mut query,
            "intermediate",
            if value { "true" } else { "false" },
        )?;
    }
    append_query(endpoint, separator, &query)
}

#[cfg(test)]
#[path = "list_subordinates_tests.rs"]
mod tests;
