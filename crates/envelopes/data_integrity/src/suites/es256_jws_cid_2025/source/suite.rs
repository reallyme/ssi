// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::encode_json::encode_guarded_json;
use reallyme_jose::jws::MAX_COMPACT_JWS_BYTES;
use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyDataIntegrityPayload;

/// Custom cryptosuite identifier.
pub const CRYPTOSUITE: &str = "es256-jws-cid-2025";

const PAYLOAD_FRAMING_BYTES: usize = 7;

pub(super) fn proof_payload(
    current_core: &str,
    created: &str,
) -> Result<Vec<u8>, super::Es256JwsCid2025Error> {
    if current_core.is_empty() || created.is_empty() {
        return Err(super::Es256JwsCid2025Error::InvalidInput);
    }
    let minimum_length = current_core
        .len()
        .checked_add(created.len())
        .and_then(|length| length.checked_add(PAYLOAD_FRAMING_BYTES))
        .ok_or(super::Es256JwsCid2025Error::InvalidInput)?;
    if minimum_length > MAX_COMPACT_JWS_BYTES {
        return Err(super::Es256JwsCid2025Error::InvalidInput);
    }
    let payload = LegacyDataIntegrityPayload::default()
        .with_current_core(current_core.to_owned())
        .with_created(created.to_owned());
    let encoded =
        encode_guarded_json(&payload).map_err(|_| super::Es256JwsCid2025Error::InvalidInput)?;
    if encoded.len() > MAX_COMPACT_JWS_BYTES {
        return Err(super::Es256JwsCid2025Error::InvalidInput);
    }
    let mut bytes = encoded.into_zeroizing();
    Ok(core::mem::take(&mut *bytes))
}

#[cfg(test)]
#[path = "suite_tests.rs"]
mod tests;
