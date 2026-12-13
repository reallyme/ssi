// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::Read;

use flate2::bufread::MultiGzDecoder;
use reallyme_codec::base64url::base64url_to_bytes;
use url::Url;
use zeroize::Zeroizing;

use super::{
    BitstringStatusInvalidReason as Reason, BitstringStatusListEntry, BitstringStatusListError,
    BitstringStatusListProofVerifier, BitstringStatusMessage, BitstringStatusPurpose,
    VerifiedBitstringStatus,
};

/// Maximum size of the secured credential supplied to the configured verifier.
pub const MAX_BITSTRING_CREDENTIAL_BYTES: usize = 2 * 1024 * 1024;
/// Maximum size of the expanded bitstring.
pub const MAX_BITSTRING_STATUS_BYTES: usize = 2 * 1024 * 1024;
/// Minimum entries required by the W3C default privacy floor.
pub const MIN_BITSTRING_STATUS_ENTRIES: usize = 131_072;

const MAX_ENCODED_LIST_BYTES: usize = 1024 * 1024;
pub(super) const MAX_URL_BYTES: usize = 4096;
const MAX_INDEX_BYTES: usize = 128;
const MAX_PURPOSES: usize = 32;
const MAX_PURPOSE_BYTES: usize = 256;
const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_STATUS_SIZE: u8 = 8;
const STATUS_CODE_COUNT: usize = 1 << MAX_STATUS_SIZE;
const BITS_PER_BYTE: usize = 8;

/// Verify a secured W3C status-list credential and read its matching entry.
///
/// Supply an already-authenticated entry and the URL under which the retriever
/// obtained the list. For a stapled list, the configured verifier must establish
/// the issuer's authority for that URL independently of the stapled bytes.
/// The signed list ID may be omitted. When present, it must equal the signed
/// entry URL. The verifier is never passed a reference derived from the response.
///
/// SSI uses the W3C default privacy floor and accepts entries from one to eight
/// bits wide. If the entry commits to explicit status messages, the selected
/// list diagnostic must agree with the corresponding entry diagnostic.
pub fn verify_bitstring_status_list<'a>(
    entry: &BitstringStatusListEntry<'a>,
    retrieved_url: &Url,
    secured_credential: &[u8],
    verifier: &dyn BitstringStatusListProofVerifier,
) -> Result<VerifiedBitstringStatus<'a>, BitstringStatusListError> {
    if secured_credential.len() > MAX_BITSTRING_CREDENTIAL_BYTES {
        return Err(Reason::CredentialTooLarge.into());
    }
    if entry.list_url.as_str().len() > MAX_URL_BYTES || !purpose_label_valid(entry.purpose) {
        return Err(Reason::MalformedEntry.into());
    }
    if entry.list_url != retrieved_url {
        return Err(Reason::ReferenceMismatch.into());
    }
    let index = parse_index(entry.index)?;
    let size = validate_size(entry.status_size.unwrap_or(1))?;
    let purpose = BitstringStatusPurpose::from(entry.purpose);
    validate_messages(entry.messages, size, size > 1)?;

    let (list, freshness) = verifier
        .verify_status_list_credential_with_freshness(entry.list_url, secured_credential)?;
    if list
        .id
        .as_ref()
        .is_some_and(|id| id.as_str() != entry.list_url.as_str())
    {
        return Err(Reason::ReferenceMismatch.into());
    }
    if list.purposes.is_empty()
        || list.purposes.len() > MAX_PURPOSES
        || list
            .purposes
            .iter()
            .any(|label| !purpose_label_valid(label))
    {
        return Err(Reason::MalformedPurposes.into());
    }
    if !list
        .purposes
        .iter()
        .any(|label| label.as_str() == entry.purpose)
    {
        return Err(Reason::PurposeMismatch.into());
    }
    let list_has_messages = list
        .purposes
        .iter()
        .any(|label| label.as_str() == "message");
    if let Some(declared) = list.status_size {
        if validate_size(declared)? != size {
            return Err(Reason::SizeMismatch.into());
        }
    } else if list_has_messages {
        return Err(Reason::SizeMismatch.into());
    }
    validate_messages(list.messages.as_deref(), size, list_has_messages)?;

    let expanded = expand(&list.encoded_list)?;
    let status = status_at(&expanded, size, index)?;
    let mut message = None;
    if purpose == BitstringStatusPurpose::Message {
        let selected = list
            .messages
            .into_iter()
            .flatten()
            .find(|candidate| candidate.status == status)
            .ok_or(Reason::MalformedMessages)?;
        if entry
            .messages
            .and_then(|messages| messages.iter().find(|candidate| candidate.status == status))
            .is_some_and(|committed| committed.message.as_str() != selected.message.as_str())
        {
            return Err(Reason::MessageMismatch.into());
        }
        message = Some(selected.message);
    }
    Ok(VerifiedBitstringStatus {
        purpose,
        status,
        message,
        freshness,
    })
}

fn purpose_label_valid(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_PURPOSE_BYTES
}

pub(super) fn parse_index(label: &str) -> Result<usize, Reason> {
    if label.is_empty()
        || label.len() > MAX_INDEX_BYTES
        || !label.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Reason::MalformedEntry);
    }
    // A decimal index larger than the machine range cannot address a bit in
    // the bounded list. Leading zeros are legal in the W3C decimal form.
    let significant = label.trim_start_matches('0');
    if significant.is_empty() {
        return Ok(0);
    }
    significant.parse().map_err(|_| Reason::IndexOutOfRange)
}

fn validate_size(size: u8) -> Result<u8, Reason> {
    if (1..=MAX_STATUS_SIZE).contains(&size) {
        Ok(size)
    } else {
        Err(Reason::UnsupportedSize)
    }
}

fn validate_messages(
    messages: Option<&[BitstringStatusMessage]>,
    size: u8,
    required: bool,
) -> Result<(), Reason> {
    let Some(table) = messages else {
        return if required {
            Err(Reason::MalformedMessages)
        } else {
            Ok(())
        };
    };
    let count = 1_usize
        .checked_shl(u32::from(size))
        .ok_or(Reason::UnsupportedSize)?;
    if table.len() != count {
        return Err(Reason::MalformedMessages);
    }
    let mut seen = [false; STATUS_CODE_COUNT];
    for entry in table {
        if usize::from(entry.status) >= count || entry.message.len() > MAX_MESSAGE_BYTES {
            return Err(Reason::MalformedMessages);
        }
        let slot = seen
            .get_mut(usize::from(entry.status))
            .ok_or(Reason::MalformedMessages)?;
        if core::mem::replace(slot, true) {
            return Err(Reason::MalformedMessages);
        }
    }
    Ok(())
}

fn expand(encoded: &str) -> Result<Zeroizing<Vec<u8>>, Reason> {
    if encoded.len() > MAX_ENCODED_LIST_BYTES {
        return Err(Reason::BitstringTooLarge);
    }
    let base64 = encoded
        .strip_prefix('u')
        .ok_or(Reason::MalformedBitstring)?;
    let compressed =
        Zeroizing::new(base64url_to_bytes(base64).map_err(|_| Reason::MalformedBitstring)?);
    let mut decoder = MultiGzDecoder::new(compressed.as_slice());
    let capacity = MAX_BITSTRING_STATUS_BYTES
        .checked_add(1)
        .ok_or(Reason::BitstringTooLarge)?;
    // Use one initialized, wiping allocation. A full buffer detects excessive
    // expansion without reallocating or trusting the GZIP size field.
    let mut expanded = Zeroizing::new(vec![0; capacity]);
    let mut written = 0_usize;
    loop {
        let destination = expanded
            .get_mut(written..)
            .ok_or(Reason::BitstringTooLarge)?;
        if destination.is_empty() {
            return Err(Reason::BitstringTooLarge);
        }
        let read = decoder
            .read(destination)
            .map_err(|_| Reason::MalformedBitstring)?;
        if read == 0 {
            expanded.truncate(written);
            return Ok(expanded);
        }
        written = written.checked_add(read).ok_or(Reason::BitstringTooLarge)?;
    }
}

fn status_at(bytes: &[u8], size: u8, index: usize) -> Result<u8, Reason> {
    let width = usize::from(size);
    let bits = bytes
        .len()
        .checked_mul(BITS_PER_BYTE)
        .ok_or(Reason::BitstringTooLarge)?;
    if bits.checked_div(width).ok_or(Reason::UnsupportedSize)? < MIN_BITSTRING_STATUS_ENTRIES {
        return Err(Reason::ListTooShort);
    }
    let start = index.checked_mul(width).ok_or(Reason::IndexOutOfRange)?;
    let end = start.checked_add(width).ok_or(Reason::IndexOutOfRange)?;
    if end > bits {
        return Err(Reason::IndexOutOfRange);
    }
    let mut status = 0_u8;
    for offset in start..end {
        let byte = bytes
            .get(offset / BITS_PER_BYTE)
            .ok_or(Reason::IndexOutOfRange)?;
        // W3C numbers the leftmost bit zero, even when a value spans bytes.
        let shift = (BITS_PER_BYTE - 1)
            .checked_sub(offset % BITS_PER_BYTE)
            .ok_or(Reason::IndexOutOfRange)?;
        status = (status << 1) | ((byte >> shift) & 1);
    }
    Ok(status)
}
