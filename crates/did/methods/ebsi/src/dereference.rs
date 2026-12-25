// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure local did:ebsi DID URL dereferencing.

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::GuardedBytes;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{DidEbsiDocument, DidEbsiError, DidEbsiErrorReason};

include!("generated/dereference_models_api.rs");

include!("generated/dereference_result_api.rs");

include!("generated/dereference_methods_api.rs");

impl DidEbsiDereferenceResult {
    fn as_bytes_impl(&self) -> &[u8] {
        &self.encoded
    }
}

impl core::fmt::Debug for DidEbsiDereferenceResult {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidEbsiDereferenceResult(<redacted>)")
    }
}

impl Zeroize for DidEbsiDereferenceResult {
    fn zeroize(&mut self) {
        self.encoded.zeroize();
    }
}

impl Drop for DidEbsiDereferenceResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidEbsiDereferenceResult {}

include!("generated/dereference_operations_api.rs");

fn dereference_did_ebsi_document_impl(
    document: &DidEbsiDocument,
    did_url: &str,
) -> Result<DidEbsiDereferenceResult, DidEbsiError> {
    let did = document
        .id()
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    if did_url == did {
        return Ok(DidEbsiDereferenceResult {
            kind: DidEbsiDereferenceKind::Document,
            encoded: document.as_bytes().to_vec().into(),
        });
    }
    let fragment = did_url
        .strip_prefix(did)
        .and_then(|suffix| suffix.strip_prefix('#'))
        .filter(|fragment| valid_fragment(fragment))
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDidUrl))?;
    let expected_len = did
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_add(fragment.len()))
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::ArithmeticOverflow))?;
    if did_url.len() != expected_len {
        return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidDidUrl));
    }
    // Registry comparison sorts members, but dereferencing must preserve
    // the original order. Borrow the resource from a temporary wiping tree.
    let original =
        identity_core_primitives::validate_json::decode_guarded_json(document.as_bytes())
            .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    let resource = ["verificationMethod", "service"]
        .into_iter()
        .filter_map(|name| original.get(name).and_then(LegacyJsonValue::as_array))
        .flatten()
        .find(|entry| entry.get("id").and_then(LegacyJsonValue::as_str) == Some(did_url))
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidDidUrl))?;
    let encoded = identity_core_primitives::encode_json::encode_guarded_json(resource)
        .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::InvalidDocument))?;
    Ok(DidEbsiDereferenceResult {
        kind: DidEbsiDereferenceKind::Fragment,
        encoded,
    })
}

fn valid_fragment(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':' | b'@')
        })
}

#[cfg(test)]
#[path = "dereference_tests.rs"]
mod tests;
