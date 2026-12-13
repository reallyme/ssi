// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    ListFederationSubordinates, ListedFederationSubordinates,
};
use reallyme_ssi_proto::GuardedJsonString;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::metadata::transport::{fetch_bound_metadata, MetadataMediaType};
use crate::validation::validate_token;
use crate::{MetadataAddressPolicy, MetadataFetcher, OauthError, OauthResult, Reason};

use super::{
    query_endpoint::{append_query, query_separator},
    validate_entity_identifier,
};

const MAX_LISTED_ENTITIES: u64 = 1_024;
const MAX_ENTITY_TYPE_FILTERS: usize = 32;
// Includes the fixed field names, separators, and both optional booleans.
const MAX_QUERY_FILTER_OVERHEAD: usize = 640;

/// Lists immediate subordinates through OpenID Federation §8.2 public HTTPS GET.
///
/// Supply the listing endpoint from authenticated authority metadata. The
/// identifiers in the response are discovery inputs for subordinate-statement
/// fetching and have no independent trust significance.
pub fn list_subordinates(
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
    let limits =
        reallyme_codec::json::Limits::default().with_container_entries(MAX_LISTED_ENTITIES);
    let entity_ids: Vec<GuardedJsonString> =
        reallyme_codec::json::from_slice(body.as_slice(), Some(&limits))
            .map_err(|_| OauthError::new(Reason::InvalidMetadata))?;
    let mut seen = BTreeSet::new();
    for entity in &entity_ids {
        let id: &str = entity.as_ref();
        validate_entity_identifier(id).map_err(|_| OauthError::new(Reason::InvalidMetadata))?;
        if !seen.insert(id) {
            return Err(OauthError::new(Reason::InvalidMetadata));
        }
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
    let mut query = Zeroizing::new(String::with_capacity(capacity));
    let mut pairs = form_urlencoded::Serializer::new(&mut *query);
    for value in &request.entity_types {
        pairs.append_pair("entity_type", value.as_ref());
    }
    if let Some(value) = request.trust_marked {
        pairs.append_pair("trust_marked", if value { "true" } else { "false" });
    }
    if let Some(value) = &request.trust_mark_type {
        pairs.append_pair("trust_mark_type", value.as_ref());
    }
    if let Some(value) = request.intermediate {
        pairs.append_pair("intermediate", if value { "true" } else { "false" });
    }
    pairs.finish();
    append_query(endpoint, separator, &query)
}

#[cfg(test)]
#[path = "list_subordinates_tests.rs"]
mod tests;
