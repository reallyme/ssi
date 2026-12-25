// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Guard JSON admission and every intermediate encoding of a public identifier.

use reallyme_codec::base64url::bytes_to_base64url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{DidJwkError, DidJwkErrorReason, DidJwkIdentifier};

pub(super) fn decode_identifier(json: &[u8]) -> Result<DidJwkIdentifier, DidJwkError> {
    let guarded = identity_core_primitives::validate_json::decode_guarded_json(json)
        .map_err(|_| DidJwkError::new(DidJwkErrorReason::InvalidJson))?;
    let identifier = DidJwkIdentifier { jwk: guarded };
    super::validate_public_jwk(&identifier.jwk)?;
    Ok(identifier)
}

impl core::fmt::Debug for DidJwkIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidJwkIdentifier([REDACTED])")
    }
}

impl Zeroize for DidJwkIdentifier {
    fn zeroize(&mut self) {
        self.jwk.zeroize();
    }
}
impl Drop for DidJwkIdentifier {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for DidJwkIdentifier {}

pub(super) fn encode_identifier(prefix: &str, json: &[u8]) -> Result<String, DidJwkError> {
    let encoded = Zeroizing::new(bytes_to_base64url(json));
    join(&[prefix, encoded.as_str()])
}

pub(super) fn append_fragment(did: &str, fragment: &str) -> Result<String, DidJwkError> {
    join(&[did, fragment])
}

fn join(parts: &[&str]) -> Result<String, DidJwkError> {
    let invalid = || DidJwkError::new(DidJwkErrorReason::SerializationFailed);
    let length = parts
        .iter()
        .try_fold(0usize, |length, part| length.checked_add(part.len()))
        .ok_or_else(invalid)?;
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(length).map_err(|_| invalid())?;
    for part in parts {
        text.push_str(part);
    }
    // Ownership of a returned public DID belongs to the caller. No temporary
    // buffer containing its identifier is retired without wiping it first.
    Ok(core::mem::take(&mut *text))
}
