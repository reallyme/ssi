// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::sha2::digest as sha2_256_digest;

use crate::ContactDeliveryError;

include!("generated/hash_operations_api.rs");

fn sha256_bytes_impl(data: &[u8]) -> [u8; 32] {
    *sha2_256_digest(data).as_bytes()
}

fn sha256_concat_impl(a: &[u8], b: &[u8], c: &[u8]) -> Result<[u8; 32], ContactDeliveryError> {
    let capacity = a
        .len()
        .checked_add(b.len())
        .and_then(|value| value.checked_add(c.len()))
        .ok_or(ContactDeliveryError::InvalidInput)?;
    // Reserve before copying so growth never leaves plaintext in an old allocation.
    let mut input = zeroize::Zeroizing::new(Vec::new());
    input
        .try_reserve_exact(capacity)
        .map_err(|_| ContactDeliveryError::MessageTooLarge)?;
    input.extend_from_slice(a);
    input.extend_from_slice(b);
    input.extend_from_slice(c);
    Ok(*sha2_256_digest(&input).as_bytes())
}
