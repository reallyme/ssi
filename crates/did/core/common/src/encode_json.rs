// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encode the generated JSON graph without retiring unwiped output buffers.

use std::io::{Error, ErrorKind, Write};

use reallyme_ssi_proto::GuardedBytes;
use zeroize::Zeroizing;

use crate::validate_json::JsonBoundaryError;

struct EncodedLength(usize);

impl Write for EncodedLength {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or(Error::from(ErrorKind::WriteZero))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize an already-bounded generated JSON representation into a wiping owner.
///
/// The counting pass retains no identifying bytes. The second pass writes
/// into an exact slice, so neither successful encoding nor a failed write can
/// release an outgrown allocation containing earlier JSON content. This is a
/// representation adapter; protocol validation and input limits remain with
/// the caller that produced the representation. Serialization must be
/// deterministic across the counting and writing passes; a length mismatch
/// fails closed and clears the partial output.
pub fn encode_guarded_json<T: serde::Serialize + ?Sized>(
    value: &T,
) -> Result<GuardedBytes, JsonBoundaryError> {
    let invalid = JsonBoundaryError::invalid_document;
    let mut length = EncodedLength(0);
    serde_json::to_writer(&mut length, value).map_err(|_| invalid())?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(length.0).map_err(|_| invalid())?;
    bytes.resize(length.0, 0);
    let mut remaining = bytes.as_mut_slice();
    serde_json::to_writer(&mut remaining, value).map_err(|_| invalid())?;
    if !remaining.is_empty() {
        return Err(invalid());
    }
    Ok(core::mem::take(&mut *bytes).into())
}
