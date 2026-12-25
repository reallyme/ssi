// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::DIDDocument;

include!("generated/parse_operations_api.rs");

fn parse_did_document_json_impl(
    bytes: &[u8],
) -> Result<DIDDocument, identity_core_primitives::validate_json::JsonBoundaryError> {
    identity_core_primitives::validate_json::validate_json(bytes)?;
    buffa::DecodeOptions::new()
        .with_max_message_size(bytes.len())
        .with_recursion_limit(32)
        .decode_json_from_slice::<reallyme_ssi_proto::generated::legacy_did_document::LegacyDIDDocument>(bytes)
    .map(|document| DIDDocument::from(&document))
    .map_err(|_| identity_core_primitives::validate_json::JsonBoundaryError::invalid_document())
}
