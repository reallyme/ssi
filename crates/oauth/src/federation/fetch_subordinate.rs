// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    EntityConfigurationIdentifiers, FetchFederationSubordinateStatement,
    ReceivedFederationSubordinateStatement,
};
use zeroize::Zeroizing;

use crate::metadata::transport::{fetch_bound_metadata, MetadataMediaType};
use crate::{MetadataAddressPolicy, MetadataFetcher, OauthError, OauthResult, Reason};

use super::{
    decode_entity_statement,
    query_endpoint::{append_pair, append_query, query_separator},
    validate_entity_identifier,
};

const SUBJECT_PARAMETER: &str = "sub";
const SUBJECT_FIELD_OVERHEAD: usize = 4;
const FORM_ENCODING_MAX_EXPANSION: usize = 3;

include!("generated/fetch_subordinate_methods_api.rs");

fn fetch_subordinate_statement_impl(
    fetcher: &dyn MetadataFetcher,
    request: &FetchFederationSubordinateStatement,
) -> OauthResult<ReceivedFederationSubordinateStatement> {
    let superior: &str = request.issuer_entity_id.as_ref();
    let subordinate: &str = request.subordinate_entity_id.as_ref();
    validate_entity_identifier(superior)?;
    validate_entity_identifier(subordinate)?;
    if superior == subordinate {
        return Err(OauthError::new(Reason::InvalidMetadata));
    }

    let endpoint = request.fetch_endpoint.as_ref();
    let separator = query_separator(endpoint, &[SUBJECT_PARAMETER])?;
    let capacity = subordinate
        .len()
        .checked_mul(FORM_ENCODING_MAX_EXPANSION)
        .and_then(|length| length.checked_add(SUBJECT_FIELD_OVERHEAD))
        .ok_or_else(|| OauthError::new(Reason::InvalidUrl))?;
    let mut query = Zeroizing::new(String::new());
    query
        .try_reserve_exact(capacity)
        .map_err(|_| crate::error::OauthError::new(crate::error::Reason::InvalidUrl))?;
    append_pair(&mut query, SUBJECT_PARAMETER, subordinate)?;
    let endpoint = append_query(endpoint, separator, &query)?;
    let mut response = fetch_bound_metadata(
        fetcher,
        endpoint,
        MetadataAddressPolicy::PublicInternet,
        MetadataMediaType::EntityStatement,
    )?;

    let claims: EntityConfigurationIdentifiers = decode_entity_statement(response.as_slice())?;
    if claims.iss.as_ref() != superior || claims.sub.as_ref() != subordinate {
        return Err(OauthError::new(Reason::InvalidMetadata));
    }
    Ok(ReceivedFederationSubordinateStatement::default()
        .with_issuer_entity_id(request.issuer_entity_id.clone())
        .with_subordinate_entity_id(request.subordinate_entity_id.clone())
        .with_subordinate_statement_jwt(core::mem::take(&mut *response)))
}
