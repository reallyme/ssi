// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure, local did:web DID URL dereferencing.

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::GuardedBytes;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::did_url::validate_absolute_did_url;
use crate::document::DidWebDocument;
use crate::error::{DidWebError, DidWebErrorReason};

const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

include!("generated/dereference_models_api.rs");

include!("generated/dereference_result_api.rs");

include!("generated/dereference_methods_api.rs");

impl DidWebDereferenceResult {
    fn as_bytes_impl(&self) -> &[u8] {
        &self.resource_json
    }
}

impl core::fmt::Debug for DidWebDereferenceResult {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidWebDereferenceResult(<redacted>)")
    }
}

impl Zeroize for DidWebDereferenceResult {
    fn zeroize(&mut self) {
        self.resource_json.zeroize();
    }
}

impl Drop for DidWebDereferenceResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidWebDereferenceResult {}

include!("generated/dereference_operations_api.rs");

fn dereference_did_web_document_impl(
    document: &DidWebDocument,
    did_url: &str,
) -> Result<DidWebDereferenceResult, DidWebError> {
    validate_absolute_did_url(did_url, false)?;
    let suffix_index = did_url.find(['/', '?', '#']).unwrap_or(did_url.len());
    let (base, suffix) = did_url
        .split_at_checked(suffix_index)
        .ok_or(DidWebError::new(DidWebErrorReason::InvalidDidUrl))?;
    if document.id() != Some(base) {
        return Err(DidWebError::new(
            DidWebErrorReason::DocumentIdentifierMismatch,
        ));
    }
    if suffix.is_empty() {
        return Ok(DidWebDereferenceResult {
            kind: DidWebDereferenceKind::Document,
            resource_json: document.as_bytes().to_vec().into(),
        });
    }
    if !suffix.starts_with('#') || suffix.len() == 1 {
        return Err(DidWebError::new(DidWebErrorReason::InvalidDidUrl));
    }
    // The comparison tree sorts objects. Project the original validated
    // document for delivery, retaining member order without caching another
    // plaintext copy throughout the lifetime of the document.
    let original =
        identity_core_primitives::validate_json::decode_guarded_json(document.as_bytes())
            .map_err(|_| DidWebError::new(DidWebErrorReason::InvalidDocument))?;
    let resource = find_fragment_resource(&original, did_url).ok_or(DidWebError::new(
        DidWebErrorReason::UnresolvedRelationshipReference,
    ))?;
    let resource_json = identity_core_primitives::encode_json::encode_guarded_json(resource)
        .map_err(|_| DidWebError::new(DidWebErrorReason::InvalidDocument))?;
    Ok(DidWebDereferenceResult {
        kind: DidWebDereferenceKind::Fragment,
        resource_json,
    })
}

fn find_fragment_resource<'a>(
    document: &'a LegacyJsonValue,
    did_url: &str,
) -> Option<&'a LegacyJsonValue> {
    let object = document.as_object()?;
    if let Some(resource) = find_by_id(object.get("verificationMethod"), did_url) {
        return Some(resource);
    }
    for relationship in RELATIONSHIPS {
        if let Some(resource) = find_by_id(object.get(relationship), did_url) {
            return Some(resource);
        }
    }
    find_by_id(object.get("service"), did_url)
}

fn find_by_id<'a>(
    values: Option<&'a LegacyJsonValue>,
    did_url: &str,
) -> Option<&'a LegacyJsonValue> {
    values?.as_array()?.iter().find(|value| {
        value
            .as_object()
            .and_then(|object| object.get("id"))
            .and_then(LegacyJsonValue::as_str)
            == Some(did_url)
    })
}
