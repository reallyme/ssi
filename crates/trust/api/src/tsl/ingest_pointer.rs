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

include!("generated/ingest_pointer_domain_api.rs");

include!("generated/ingest_pointer_operations_api.rs");

fn ingest_trusted_list_from_authenticated_pointer_impl(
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
