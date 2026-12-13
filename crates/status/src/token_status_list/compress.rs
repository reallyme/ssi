// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(any(feature = "native", feature = "wasm"))]
use std::io::Read;
use std::io::{Cursor, ErrorKind, Write};

#[cfg(any(feature = "native", feature = "wasm"))]
use flate2::read::ZlibDecoder;
use flate2::{write::ZlibEncoder, Compression};
use reallyme_codec::base64url::bytes_to_base64url;
use zeroize::Zeroizing;

use super::model::{
    TokenStatusBits, TokenStatusListError, TokenStatusListInvalidReason, TokenStatusListPayload,
    TokenStatusValue, VerifiedTokenStatusList, MAX_COMPRESSED_STATUS_BYTES,
    MAX_TOKEN_STATUS_ENTRIES,
};

/// Pack status values least-significant-bit first within each byte.
pub fn pack_token_status_values(
    values: &[u8],
    bits: TokenStatusBits,
) -> Result<Vec<u8>, TokenStatusListError> {
    if values.is_empty() || values.len() > MAX_TOKEN_STATUS_ENTRIES {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidLength,
        ));
    }
    if values.iter().any(|value| *value > bits.maximum_value()) {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::StatusValueOutOfRange,
        ));
    }
    let width = usize::from(bits.width());
    let total_bits = values
        .len()
        .checked_mul(width)
        .ok_or(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidLength,
        ))?;
    let byte_len = total_bits
        .checked_add(7)
        .ok_or(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidLength,
        ))?
        / 8;
    let mut packed = Zeroizing::new(vec![0_u8; byte_len]);
    for (index, value) in values.iter().copied().enumerate() {
        let bit_offset = index
            .checked_mul(width)
            .ok_or(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidLength,
            ))?;
        let byte_index = bit_offset / 8;
        let shift = u32::try_from(bit_offset % 8).map_err(|_| {
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidLength)
        })?;
        let byte = packed
            .get_mut(byte_index)
            .ok_or(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidLength,
            ))?;
        *byte |= value << shift;
    }
    Ok(core::mem::take(&mut *packed))
}

/// Read one packed status value using draft-defined least-significant-bit order.
///
/// `bits` is supplied by the caller. For an authenticated list, prefer
/// [`VerifiedTokenStatusList::status`], which reads the width from the signed
/// `status_list.bits` claim.
pub(crate) fn token_status_value(
    packed: &[u8],
    bits: TokenStatusBits,
    index: usize,
) -> Result<u8, TokenStatusListError> {
    let width = usize::from(bits.width());
    let bit_offset = index
        .checked_mul(width)
        .ok_or(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIndex,
        ))?;
    let byte_index = bit_offset / 8;
    let byte = packed
        .get(byte_index)
        .copied()
        .ok_or(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIndex,
        ))?;
    let shift = u32::try_from(bit_offset % 8).map_err(|_| {
        TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidIndex)
    })?;
    Ok((byte >> shift) & bits.maximum_value())
}

#[cfg(test)]
#[path = "compress_tests.rs"]
mod tests;

impl VerifiedTokenStatusList {
    /// Read the status value at `index` using the bit width from the
    /// authenticated `status_list.bits` claim.
    pub fn status(&self, index: usize) -> Result<TokenStatusValue, TokenStatusListError> {
        let bits = TokenStatusBits::from_width(self.claims.status_list.bits).ok_or(
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidBits),
        )?;
        match token_status_value(&self.packed_statuses, bits, index)? {
            0 => Ok(TokenStatusValue::Valid),
            1 => Ok(TokenStatusValue::Invalid),
            2 => Ok(TokenStatusValue::Suspended),
            _ => Err(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::UnsupportedStatusValue,
            )),
        }
    }
}

/// Pack and compress status values into the draft-21 JSON claim shape.
pub fn build_token_status_list_payload(
    values: &[u8],
    bits: TokenStatusBits,
    aggregation_uri: Option<String>,
) -> Result<TokenStatusListPayload, TokenStatusListError> {
    let packed = Zeroizing::new(pack_token_status_values(values, bits)?);
    let compressed = compress_status_bytes(&packed)?;
    Ok(TokenStatusListPayload {
        bits: bits.width(),
        lst: bytes_to_base64url(&compressed),
        aggregation_uri,
    })
}

pub(crate) fn compress_status_bytes(
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    let capacity = MAX_COMPRESSED_STATUS_BYTES
        .checked_add(1)
        .ok_or(TokenStatusListError::Encoding)?;
    // A fixed output slice keeps partial output under one wiping owner even
    // when the compressor fails or the encoded list exceeds its limit.
    let mut compressed = Zeroizing::new(vec![0; capacity]);
    let output = Cursor::new(compressed.as_mut_slice());
    let mut encoder = ZlibEncoder::new(output, Compression::best());
    let encoding_error = |error: std::io::Error| {
        if error.kind() == ErrorKind::WriteZero {
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidCompressedList)
        } else {
            TokenStatusListError::Encoding
        }
    };
    encoder.write_all(bytes).map_err(encoding_error)?;
    let output = encoder.finish().map_err(encoding_error)?;
    let length = usize::try_from(output.position()).map_err(|_| TokenStatusListError::Encoding)?;
    if length > MAX_COMPRESSED_STATUS_BYTES {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidCompressedList,
        ));
    }
    compressed.truncate(length);
    Ok(compressed)
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) fn decompress_status_bytes(
    compressed: &[u8],
    bits: u8,
) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    if compressed.is_empty() || compressed.len() > MAX_COMPRESSED_STATUS_BYTES {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidCompressedList,
        ));
    }
    let mut decoder = ZlibDecoder::new(compressed);
    let width = match bits {
        1 | 2 | 4 | 8 => usize::from(bits),
        _ => {
            return Err(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidBits,
            ));
        }
    };
    let maximum_output = MAX_TOKEN_STATUS_ENTRIES
        .checked_mul(width)
        .and_then(|total_bits| total_bits.checked_add(7))
        .map(|rounded_bits| rounded_bits / 8)
        .ok_or(TokenStatusListError::Encoding)?;
    let read_limit = u64::try_from(maximum_output)
        .map_err(|_| TokenStatusListError::Encoding)?
        .checked_add(1)
        .ok_or(TokenStatusListError::Encoding)?;
    // Reserve the complete bounded result before reading. Growing a Vec can
    // release an earlier allocation containing status bytes without wiping it.
    let capacity = usize::try_from(read_limit).map_err(|_| TokenStatusListError::Encoding)?;
    let mut output = Zeroizing::new(Vec::with_capacity(capacity));
    {
        let mut bounded = decoder.by_ref().take(read_limit);
        bounded.read_to_end(&mut output).map_err(|_| {
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidCompressedList)
        })?;
    }
    let consumed = usize::try_from(decoder.total_in()).map_err(|_| {
        TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidCompressedList)
    })?;
    if consumed != compressed.len() {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidCompressedList,
        ));
    }
    if output.is_empty() || output.len() > maximum_output {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidCompressedList,
        ));
    }
    Ok(output)
}
