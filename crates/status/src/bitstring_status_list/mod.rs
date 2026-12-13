// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local verification of W3C Bitstring Status List v1.0.
//!
//! Provide an entry from an authenticated VC, the local response bytes, and a
//! trusted verifier for the list credential's proof format. The proof verifier
//! owns credential model validation and issuer trust. This module binds the
//! result to the requested list and applies the W3C status algorithm.

mod model;
mod vc_jwt;
mod verify;

pub use model::{
    AuthenticatedBitstringStatusList, BitstringCredentialProofError, BitstringStatusInvalidReason,
    BitstringStatusListEntry, BitstringStatusListError, BitstringStatusListFreshness,
    BitstringStatusListProofVerifier, BitstringStatusMessage, BitstringStatusPurpose,
    VerifiedBitstringStatus,
};
pub use vc_jwt::{
    verify_bitstring_vc_jwt_entry, AuthenticatedBitstringVcJwtEntry, BitstringVcJwtIssuer,
    BitstringVcJwtListVerifier, BITSTRING_VC_JWT_MEDIA_TYPE,
};
pub use verify::{
    verify_bitstring_status_list, MAX_BITSTRING_CREDENTIAL_BYTES, MAX_BITSTRING_STATUS_BYTES,
    MIN_BITSTRING_STATUS_ENTRIES,
};
