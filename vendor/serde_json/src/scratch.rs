// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::{Error, ErrorCode, Result};
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn clear(bytes: &mut Vec<u8>) {
    bytes.as_mut_slice().zeroize();
    bytes.clear();
}

pub(crate) fn reserve(bytes: &mut Vec<u8>, additional: usize) -> Result<()> {
    let allocation_error = || Error::syntax(ErrorCode::ScratchAllocationFailed, 0, 0);
    let needed = bytes
        .len()
        .checked_add(additional)
        .ok_or_else(allocation_error)?;
    if needed <= bytes.capacity() {
        return Ok(());
    }

    let capacity = bytes
        .capacity()
        .checked_mul(2)
        .unwrap_or(needed)
        .max(needed)
        .max(8);
    // Vec growth may move the allocation without clearing it. Reserve a new
    // allocation first, then wipe the old one before releasing it.
    let mut replacement = Zeroizing::new(Vec::new());
    replacement
        .try_reserve_exact(capacity)
        .map_err(|_| allocation_error())?;
    replacement.extend_from_slice(bytes);
    core::mem::swap(&mut *replacement, bytes);
    Ok(())
}

#[inline]
pub(crate) fn push(bytes: &mut Vec<u8>, item: u8) -> Result<()> {
    reserve(bytes, 1)?;
    bytes.push(item);
    Ok(())
}

pub(crate) fn extend(bytes: &mut Vec<u8>, input: &[u8]) -> Result<()> {
    reserve(bytes, input.len())?;
    bytes.extend_from_slice(input);
    Ok(())
}
