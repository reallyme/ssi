// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_revocation_core::StatusChecker;
use identity_trust_tsl_openssl::{
    verify_tsl_xml_openssl_from_authenticated_pointer, AuthenticatedPointerVerification,
};
use time::OffsetDateTime;

use super::{
    map_tsl_openssl_error, trust_list_xml_from_bytes, validate_trust_list_sequence_preflight,
    TrustedListAnchors, TslMediaType, VerifiedTrustedList,
};
use crate::TrustApiResult;

/// Borrowed native-host input for admitting a fetched Member State trusted list.
pub struct TrustedListPointerIngestion<'a> {
    /// Externally bootstrapped EU LOTL returned by [`super::ingest_eu_trusted_list`].
    pub parent: &'a VerifiedTrustedList,
    /// Index in the authenticated parent's pointer list.
    pub pointer_index: usize,
    /// Effective URL from which the host obtained the child bytes.
    pub fetched_url: &'a str,
    /// Media type observed by the host for the child response.
    pub fetched_media_type: TslMediaType,
    /// Bounded XML response body obtained by the host.
    pub xml: &'a [u8],
    /// Configured anchors available for verification of the child's signer.
    pub trust_anchors: &'a TrustedListAnchors,
    /// Persisted sequence for this child URL. Use zero on first ingestion.
    pub last_accepted_sequence_number: u64,
    /// Host evaluation time for the parent, child, and signer evidence.
    pub now: OffsetDateTime,
    /// Host-provided revocation status checker for the signer path.
    pub status_checker: &'a dyn StatusChecker,
}

/// Admit a child trusted list using a pointer in an authenticated EU LOTL.
///
/// The host applies its origin, redirect, and traversal budgets during fetch.
/// This operation binds the effective URL, media type, signed list qualifiers,
/// and exact TLSO signer to the parent pointer, then enforces the child's
/// persisted sequence floor before returning authenticated trust data.
///
/// # Errors
/// Returns typed trust API errors for invalid input, pointer mismatches,
/// expired lists, rollback, or signature and signer verification failures.
pub fn ingest_trusted_list_from_authenticated_pointer(
    request: TrustedListPointerIngestion<'_>,
) -> TrustApiResult<VerifiedTrustedList> {
    let xml = trust_list_xml_from_bytes(request.xml)?;
    validate_trust_list_sequence_preflight(xml, request.last_accepted_sequence_number)?;
    let verified =
        verify_tsl_xml_openssl_from_authenticated_pointer(AuthenticatedPointerVerification {
            parent: request.parent,
            pointer_index: request.pointer_index,
            fetched_url: request.fetched_url,
            fetched_media_type: request.fetched_media_type,
            xml,
            trust_roots: request.trust_anchors.roots(),
            now: request.now,
            policy: envelopes_x509::tsl_signer_policy(),
            status_checker: request.status_checker,
        })
        .map_err(map_tsl_openssl_error)?;
    verified
        .validate_sequence_number(request.last_accepted_sequence_number)
        .map_err(map_tsl_openssl_error)?;
    Ok(verified)
}
