// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Test-only construction of deliberately malformed CBOR verification fixtures.
//!
//! Production encoding always uses Codec. Keeping this separate writer lets
//! unchanged negative tests create duplicate-key and over-depth signed inputs
//! without disabling any production encoding or verification checks.

use crate::MdocEnvelopeError;
use ciborium::value::Value;
use std::io::{Cursor, Error, ErrorKind, Write};
use zeroize::Zeroizing;

struct EncodedLength {
    bytes: usize,
}
impl Write for EncodedLength {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let Some(length) = self
            .bytes
            .checked_add(bytes.len())
            .filter(|length| *length <= crate::MAX_MDOC_CBOR_INPUT_BYTES)
        else {
            return Err(Error::from(ErrorKind::WriteZero));
        };
        self.bytes = length;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

pub(crate) fn cbor_value_to_bytes(value: &Value) -> Result<Vec<u8>, MdocEnvelopeError> {
    let mut length = EncodedLength { bytes: 0 };
    ciborium::ser::into_writer(value, &mut length).map_err(|_| MdocEnvelopeError::Cbor)?;
    let size = length.bytes;
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(size)
        .map_err(|_| MdocEnvelopeError::Cbor)?;
    output.resize(size, 0);
    let mut writer = Cursor::new(output.as_mut_slice());
    ciborium::ser::into_writer(value, &mut writer).map_err(|_| MdocEnvelopeError::Cbor)?;
    let written = usize::try_from(writer.position()).map_err(|_| MdocEnvelopeError::Cbor)?;
    if written != length.bytes {
        return Err(MdocEnvelopeError::Cbor);
    }
    Ok(core::mem::take(&mut *output))
}
