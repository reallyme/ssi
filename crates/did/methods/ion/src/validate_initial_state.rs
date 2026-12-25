// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticate the two content-addressed links in a long-form ION identifier.

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_codec::jcs::canonicalize_json_text;
use reallyme_ssi_proto::generated::legacy_json::{legacy_json_value::Kind, LegacyJsonValue};
use zeroize::Zeroizing;

use crate::{DidIonError, DidIonErrorReason};

const SHA256_MULTIHASH_PREFIX: [u8; 2] = [0x12, 0x20];
const MULTIHASH_BYTES: usize = 34;
const ENCODED_MULTIHASH_BYTES: usize = 46;
const MAX_ENCODED_INITIAL_STATE_BYTES: usize = 22_000;
const MAX_DELTA_BYTES: usize = 1_000;

pub(crate) fn validate_suffix(suffix: &str) -> Result<(), DidIonError> {
    if suffix.is_empty() {
        return Err(DidIonError::new(DidIonErrorReason::EmptySuffix));
    }
    validate_multihash(suffix).map_err(|_| DidIonError::new(DidIonErrorReason::InvalidSuffix))
}

fn validate_multihash(encoded: &str) -> Result<(), DidIonError> {
    if encoded.len() != ENCODED_MULTIHASH_BYTES {
        return Err(invalid());
    }
    let bytes = Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| invalid())?);
    if bytes.len() != MULTIHASH_BYTES
        || !bytes.starts_with(&SHA256_MULTIHASH_PREFIX)
        || bytes_to_base64url(&bytes) != encoded
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn validate_initial_state(suffix: &str, encoded: &str) -> Result<(), DidIonError> {
    if encoded.len() > MAX_ENCODED_INITIAL_STATE_BYTES {
        return Err(DidIonError::new(DidIonErrorReason::TooLarge));
    }
    let decoded = Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| invalid())?);
    if bytes_to_base64url(&decoded) != encoded {
        return Err(invalid());
    }
    let root = identity_core_primitives::validate_json::decode_guarded_json(&decoded)
        .map_err(|_| invalid())?;
    require_pair(&root)?;
    let text = core::str::from_utf8(&decoded).map_err(|_| invalid())?;
    let canonical = Zeroizing::new(canonicalize_json_text(text).map_err(|_| invalid())?);
    if canonical.as_bytes() != decoded.as_slice() {
        return Err(invalid());
    }
    let suffix_data = root.get("suffixData").ok_or_else(invalid)?;
    require_pair(suffix_data)?;
    let delta = root.get("delta").ok_or_else(invalid)?;
    require_pair(delta)?;
    let delta_hash = suffix_data
        .get("deltaHash")
        .and_then(LegacyJsonValue::as_str)
        .ok_or_else(invalid)?;
    let recovery = suffix_data
        .get("recoveryCommitment")
        .and_then(LegacyJsonValue::as_str)
        .ok_or_else(invalid)?;
    validate_multihash(delta_hash)?;
    validate_multihash(recovery)?;
    // Require a byte-exact JCS round trip of the whole generated graph
    // before trusting subtree commitments. This also protects against a
    // projection that rounds a number differently inside a nested patch.
    if canonical_projection(&root)?.as_bytes() != decoded.as_slice() {
        return Err(invalid());
    }
    let canonical_suffix = canonical_projection(suffix_data)?;
    let canonical_delta = canonical_projection(delta)?;
    if hash_encoded(canonical_suffix.as_bytes()) != suffix {
        return Err(DidIonError::new(DidIonErrorReason::SuffixMismatch));
    }
    if canonical_delta.len() > MAX_DELTA_BYTES {
        return Err(DidIonError::new(DidIonErrorReason::TooLarge));
    }
    if delta
        .get("patches")
        .and_then(LegacyJsonValue::as_array)
        .is_none()
    {
        return Err(invalid());
    }
    validate_multihash(
        delta
            .get("updateCommitment")
            .and_then(LegacyJsonValue::as_str)
            .ok_or_else(invalid)?,
    )?;
    if hash_encoded(canonical_delta.as_bytes()) != delta_hash {
        return Err(DidIonError::new(DidIonErrorReason::DeltaHashMismatch));
    }
    Ok(())
}

fn canonical_projection(value: &LegacyJsonValue) -> Result<Zeroizing<String>, DidIonError> {
    use identity_core_primitives::encode_json::encode_guarded_json_with_limit;
    let encoded = encode_guarded_json_with_limit(value, MAX_ENCODED_INITIAL_STATE_BYTES)
        .map_err(|_| invalid())?;
    let text = core::str::from_utf8(encoded.as_slice()).map_err(|_| invalid())?;
    canonicalize_json_text(text)
        .map(Zeroizing::new)
        .map_err(|_| invalid())
}

fn hash_encoded(bytes: &[u8]) -> String {
    let digest = reallyme_crypto::sha2::digest(bytes);
    let mut multihash = [0_u8; MULTIHASH_BYTES];
    let [first, second, payload @ ..] = &mut multihash;
    [*first, *second] = SHA256_MULTIHASH_PREFIX;
    *payload = *digest.as_bytes();
    bytes_to_base64url(&multihash)
}

fn invalid() -> DidIonError {
    DidIonError::new(DidIonErrorReason::InvalidInitialState)
}

// Only the two fixed members are admitted in each Sidetree commitment.
// Keep all decoded text in the generated wiping owner, including on failure.
fn require_pair(value: &LegacyJsonValue) -> Result<(), DidIonError> {
    match value.kind.as_ref() {
        Some(Kind::ObjectValue(object)) if object.members.len() == 2 => Ok(()),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests;
