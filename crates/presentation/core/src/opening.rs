// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message, ViewEncode};
use codec_base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    ClaimOpening, ClaimOpeningView,
};
use zeroize::Zeroizing;

use crate::VpError;

// This envelope is private to the Merkle presentation protocol. Its disclosure
// is a single canonical protobuf message, never an RFC 9901 disclosure array.
const MAX_ENCODED_BYTES: usize = 2_000_000;
const MAX_WIRE_BYTES: usize = MAX_ENCODED_BYTES / 4 * 3;

include!("generated/opening_operations_api.rs");

fn encode_opening_impl(opening: &ClaimOpeningView<'_>) -> Result<String, VpError> {
    let len = opening
        .try_encoded_len()
        .map_err(|_| VpError::InvalidDisclosure)?;
    let capacity = usize::try_from(len).map_err(|_| VpError::InvalidDisclosure)?;
    if capacity == 0 || capacity > MAX_WIRE_BYTES {
        return Err(VpError::InvalidDisclosure);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| VpError::InvalidDisclosure)?;
    opening
        .try_encode_bounded(len, &mut *bytes)
        .map_err(|_| VpError::InvalidDisclosure)?;
    Ok(bytes_to_base64url(&bytes))
}

fn decode_opening_impl(
    encoded: &str,
    max_claim_path_bytes: usize,
    max_merkle_depth: usize,
) -> Result<ClaimOpening, VpError> {
    if encoded.is_empty() || encoded.len() > MAX_ENCODED_BYTES {
        return Err(VpError::InvalidDisclosure);
    }
    let bytes =
        Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| VpError::InvalidDisclosure)?);
    let opening = DecodeOptions::new()
        .with_max_message_size(MAX_WIRE_BYTES)
        .with_element_memory_limit(MAX_WIRE_BYTES)
        .reject_unknown_fields()
        .decode_from_slice::<ClaimOpening>(&bytes)
        .map_err(|_| VpError::InvalidDisclosure)?;
    if opening.claim_path.as_ref().is_empty()
        || opening.claim_path.as_ref().len() > max_claim_path_bytes
        || opening.merkle_path.len() > max_merkle_depth
    {
        return Err(VpError::InvalidDisclosure);
    }
    // Protobuf accepts repeated singular fields, reordered fields and alternate
    // varints. Reject any second representation of a bound disclosure.
    let canonical = Zeroizing::new(
        opening
            .try_encode_to_vec()
            .map_err(|_| VpError::InvalidDisclosure)?,
    );
    if canonical.as_slice() != bytes.as_slice() {
        return Err(VpError::InvalidDisclosure);
    }
    Ok(opening)
}

#[cfg(test)]
#[path = "opening_tests.rs"]
mod tests;
