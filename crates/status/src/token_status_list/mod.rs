// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! IETF OAuth Token Status List draft-21 JWT and CWT claim profile.

pub(super) mod aggregation;
#[cfg(any(feature = "native", feature = "wasm"))]
mod bound_status_key;
#[cfg(any(feature = "native", feature = "wasm", kani))]
mod check_freshness;
mod compress;
#[cfg(any(feature = "native", feature = "wasm"))]
mod cwt;
#[cfg(any(feature = "native", feature = "wasm"))]
mod issue_jwt;
mod map_error;
mod model;
mod redact_list_diagnostics;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_jwt;

pub use compress::{build_token_status_list_payload, pack_token_status_values};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use cwt::{
    issue_token_status_list_cwt, issue_token_status_list_cwt_with_signer,
    verify_token_status_list_cwt,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use issue_jwt::{issue_token_status_list_jwt, issue_token_status_list_jwt_with_signer};
pub use model::{
    TokenStatusBits, TokenStatusListClaims, TokenStatusListError, TokenStatusListFreshnessPolicy,
    TokenStatusListInvalidReason, TokenStatusListPayload, TokenStatusListProfile, TokenStatusValue,
    VerifiedTokenStatusList, DEFAULT_TOKEN_STATUS_LIST_MAX_AGE_SECS,
    MAX_TOKEN_STATUS_X5C_CERTIFICATES, MAX_TOKEN_STATUS_X5C_CERTIFICATE_BYTES,
    MAX_TOKEN_STATUS_X5C_CHAIN_BYTES, STATUS_LIST_CWT_CONTENT_FORMAT, STATUS_LIST_CWT_MEDIA_TYPE,
    STATUS_LIST_JWT_MEDIA_TYPE, STATUS_LIST_JWT_TYPE,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_jwt::{
    verify_token_status_list_jwt, verify_token_status_list_jwt_with_bound_jwk,
    verify_token_status_list_jwt_with_x5c,
};

#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_certificate_cwt;
#[cfg(any(feature = "native", feature = "wasm"))]
mod authenticate_certificate_cwt_with_suite;
#[cfg(any(feature = "native", feature = "wasm"))]
mod certificate_list_model;
#[cfg(any(feature = "native", feature = "wasm"))]
mod read_certificate_cwt;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_certificate_cwt;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_identifier_cwt;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use certificate_list_model::{
    RetrievedStatusCwt, RevocationStatus, VerifiedIdentifierList, IDENTIFIER_LIST_CWT_MEDIA_TYPE,
    MAX_IDENTIFIER_LIST_ENTRIES, MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES,
    MAX_IDENTIFIER_LIST_METADATA_ENTRIES,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_certificate_cwt::{
    verify_token_status_list_cwt_with_x5chain, verify_token_status_list_cwt_with_x5chain_and_suite,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_identifier_cwt::{
    verify_identifier_list_cwt_with_x5chain, verify_identifier_list_cwt_with_x5chain_and_suite,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use model::{MAX_COMPRESSED_STATUS_BYTES, MAX_TOKEN_STATUS_CWT_BYTES};
