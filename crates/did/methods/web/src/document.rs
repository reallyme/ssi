// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure did:web DID-document parsing and validation.

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{DidWebError, DidWebErrorReason, DidWebJsonLdError};
use crate::method::DidWebIdentifier;

mod validate;

use validate::{validate_document, validate_shape_limits};
include!("generated/document_models_api.rs");

impl Default for DidWebDocumentLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            max_depth: 32,
            max_nodes: 4096,
        }
    }
}

include!("generated/document_providers_api.rs");

include!("generated/document_methods_api.rs");

impl DidWebDocument {
    fn as_json_impl(&self) -> &LegacyJsonValue {
        &self.value
    }

    fn id_impl(&self) -> Option<&str> {
        self.value.get("id").and_then(LegacyJsonValue::as_str)
    }

    fn as_bytes_impl(&self) -> &[u8] {
        &self.encoded
    }
}

impl core::fmt::Debug for DidWebDocument {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidWebDocument(<redacted>)")
    }
}

impl Zeroize for DidWebDocument {
    fn zeroize(&mut self) {
        self.value.zeroize();
        self.encoded.zeroize();
        self.encoded.clear();
    }
}

impl Drop for DidWebDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidWebDocument {}

include!("generated/document_operations_api.rs");

fn parse_and_validate_did_web_document_impl(
    requested: &DidWebIdentifier,
    bytes: &[u8],
    limits: DidWebDocumentLimits,
) -> Result<DidWebDocument, DidWebError> {
    parse_and_validate_document(requested, bytes, limits, None)
}

fn parse_and_validate_did_web_document_with_json_ld_processor_impl(
    requested: &DidWebIdentifier,
    bytes: &[u8],
    limits: DidWebDocumentLimits,
    processor: &dyn DidWebJsonLdProcessor,
) -> Result<DidWebDocument, DidWebError> {
    parse_and_validate_document(requested, bytes, limits, Some(processor))
}

fn parse_and_validate_document(
    requested: &DidWebIdentifier,
    bytes: &[u8],
    limits: DidWebDocumentLimits,
    processor: Option<&dyn DidWebJsonLdProcessor>,
) -> Result<DidWebDocument, DidWebError> {
    if bytes.is_empty() || bytes.len() > limits.max_bytes {
        return Err(DidWebError::new(DidWebErrorReason::ResponseTooLarge));
    }
    let value = identity_core_primitives::validate_json::decode_ordered_document(bytes)
        .map_err(|_| DidWebError::new(DidWebErrorReason::InvalidDocument))?;
    let mut document = DidWebDocument {
        value,
        encoded: Vec::new(),
    };
    validate_shape_limits(&document.value, limits)?;
    if document.value.get("@context").is_some() {
        let processor = processor.ok_or(DidWebError::new(
            DidWebErrorReason::JsonLdProcessorUnavailable,
        ))?;
        processor
            .validate_json_ld(bytes)
            .map_err(|_| DidWebError::new(DidWebErrorReason::InvalidJsonLd))?;
    }
    validate_document(requested, &document.value)?;
    document.encoded = bytes.to_vec();
    Ok(document)
}
