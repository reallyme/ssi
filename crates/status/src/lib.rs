// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential status-list model and verification policy.
//!
//! This crate owns local status-list checks only. It does not fetch status
//! lists, resolve DIDs, or prescribe OpenID/OAuth transport behavior.

#[cfg(any(feature = "native", feature = "wasm"))]
pub mod bitstring_status_list;
mod configuration;
mod error;
mod model;
mod payload;
#[cfg(feature = "proto")]
mod proto;
mod token_status_list;
mod verify;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_configured_token_status;

pub use configuration::{
    validate_credential_status_configuration, ConfiguredCredentialStatusList,
    CredentialStatusConfigurationError, ValidatedCredentialStatusConfiguration,
};
pub use error::{CredentialStatusError, CredentialStatusInvalidReason};
pub use model::{StatusList, StatusListAlgorithm, StatusListSignature, StatusPurpose};
pub use payload::status_list_signing_payload;
#[cfg(feature = "proto")]
pub use proto::{status_list_from_proto, status_list_to_proto};
pub use token_status_list::aggregation::{
    parse_token_status_list_aggregation, TokenStatusListAggregation,
    TokenStatusListAggregationError, MAX_STATUS_AGGREGATION_BYTES, MAX_STATUS_AGGREGATION_URIS,
    MAX_STATUS_AGGREGATION_URI_BYTES,
};
pub use token_status_list::{
    build_token_status_list_payload, pack_token_status_values, TokenStatusBits,
    TokenStatusListClaims, TokenStatusListError, TokenStatusListFreshnessPolicy,
    TokenStatusListInvalidReason, TokenStatusListPayload, TokenStatusListProfile, TokenStatusValue,
    VerifiedTokenStatusList, DEFAULT_TOKEN_STATUS_LIST_MAX_AGE_SECS,
    MAX_TOKEN_STATUS_X5C_CERTIFICATES, MAX_TOKEN_STATUS_X5C_CERTIFICATE_BYTES,
    MAX_TOKEN_STATUS_X5C_CHAIN_BYTES, STATUS_LIST_CWT_CONTENT_FORMAT, STATUS_LIST_CWT_MEDIA_TYPE,
    STATUS_LIST_JWT_MEDIA_TYPE, STATUS_LIST_JWT_TYPE,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use token_status_list::{
    issue_token_status_list_cwt, issue_token_status_list_cwt_with_signer,
    issue_token_status_list_jwt, issue_token_status_list_jwt_with_signer,
    verify_identifier_list_cwt_with_x5chain, verify_identifier_list_cwt_with_x5chain_and_suite,
    verify_token_status_list_cwt, verify_token_status_list_cwt_with_x5chain,
    verify_token_status_list_cwt_with_x5chain_and_suite, verify_token_status_list_jwt,
    verify_token_status_list_jwt_with_bound_jwk, verify_token_status_list_jwt_with_x5c,
    RetrievedStatusCwt, RevocationStatus, VerifiedIdentifierList, IDENTIFIER_LIST_CWT_MEDIA_TYPE,
    MAX_COMPRESSED_STATUS_BYTES, MAX_IDENTIFIER_LIST_ENTRIES, MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES,
    MAX_IDENTIFIER_LIST_METADATA_ENTRIES, MAX_TOKEN_STATUS_CWT_BYTES,
};
pub use verify::{
    validate_status_list, verify_status, verify_status_list_authenticity_with_policy,
    verify_status_with_policy, StatusListFreshnessPolicy, StatusListVerifier,
    DEFAULT_STATUS_LIST_MAX_AGE_SECS, MAX_STATUS_LIST_ENTRIES,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_configured_token_status::{
    verify_configured_token_status_list_jwt, ConfiguredTokenStatusError,
};
