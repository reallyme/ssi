// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyDataIntegrityPayload;
use zeroize::Zeroizing;

/// Custom cryptosuite identifier.
pub const CRYPTOSUITE: &str = "es256-jws-cid-2025";

const MAX_JSON_ESCAPE_BYTES: usize = 6;
const PAYLOAD_FRAMING_BYTES: usize = 7;

pub(super) fn join_segments(
    segments: &[&str],
) -> Result<Zeroizing<String>, super::Es256JwsCid2025Error> {
    let separators = segments
        .len()
        .checked_sub(1)
        .ok_or(super::Es256JwsCid2025Error::InvalidInput)?;
    let capacity = segments
        .iter()
        .try_fold(separators, |length, segment| {
            length.checked_add(segment.len())
        })
        .ok_or(super::Es256JwsCid2025Error::InvalidInput)?;
    let mut result = Zeroizing::new(String::new());
    result
        .try_reserve_exact(capacity)
        .map_err(|_| super::Es256JwsCid2025Error::InvalidInput)?;
    // Reserve the complete compact frame before copying identifying payloads.
    // A growing ordinary String would retire earlier copies without wiping.
    for (index, segment) in segments.iter().enumerate() {
        if index != 0 {
            result.push('.');
        }
        result.push_str(segment);
    }
    Ok(result)
}

pub(super) fn proof_payload(
    current_core: &str,
    created: &str,
) -> Result<Vec<u8>, super::Es256JwsCid2025Error> {
    if current_core.is_empty() || created.is_empty() {
        return Err(super::Es256JwsCid2025Error::InvalidInput);
    }
    let capacity = current_core
        .len()
        .checked_add(created.len())
        .and_then(|length| length.checked_mul(MAX_JSON_ESCAPE_BYTES))
        .and_then(|length| length.checked_add(PAYLOAD_FRAMING_BYTES))
        .ok_or(super::Es256JwsCid2025Error::InvalidInput)?;
    let payload = LegacyDataIntegrityPayload::default()
        .with_current_core(current_core.to_owned())
        .with_created(created.to_owned());
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| super::Es256JwsCid2025Error::InvalidInput)?;
    bytes.resize(capacity, 0);
    let mut remaining = bytes.as_mut_slice();
    serde_json::to_writer(&mut remaining, &payload)
        .map_err(|_| super::Es256JwsCid2025Error::InvalidInput)?;
    let length = capacity
        .checked_sub(remaining.len())
        .ok_or(super::Es256JwsCid2025Error::InvalidInput)?;
    bytes.truncate(length);
    // Successful encoding transfers the allocation to the caller's wiping owner.
    Ok(core::mem::take(&mut *bytes))
}

#[cfg(test)]
#[path = "suite_tests.rs"]
mod tests;
