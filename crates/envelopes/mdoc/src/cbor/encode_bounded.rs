// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{Cursor, Error, ErrorKind, Write};

use ciborium::value::Value;
use zeroize::Zeroizing;

use crate::MdocEnvelopeError;

struct EncodedLength {
    bytes: usize,
    maximum: usize,
    exceeded: bool,
}

impl Write for EncodedLength {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let Some(length) = self
            .bytes
            .checked_add(bytes.len())
            .filter(|length| *length <= self.maximum)
        else {
            self.exceeded = true;
            return Err(Error::from(ErrorKind::WriteZero));
        };
        self.bytes = length;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

pub(super) fn encode_bounded(value: &Value) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    encode_bounded_with_limit(
        value,
        crate::MAX_MDOC_CBOR_INPUT_BYTES,
        MdocEnvelopeError::Cbor,
    )
}

pub(super) fn encode_bounded_with_limit(
    value: &Value,
    maximum: usize,
    limit_error: MdocEnvelopeError,
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    // Measure without retaining any content. Serializing once into a growing
    // Vec could release earlier identifying bytes when that Vec reallocates.
    let mut length = EncodedLength {
        bytes: 0,
        maximum,
        exceeded: false,
    };
    if ciborium::ser::into_writer(value, &mut length).is_err() {
        return Err(if length.exceeded {
            limit_error
        } else {
            MdocEnvelopeError::Cbor
        });
    }
    let mut output = Zeroizing::new(vec![0; length.bytes]);
    let mut writer = Cursor::new(output.as_mut_slice());
    ciborium::ser::into_writer(value, &mut writer).map_err(|_| MdocEnvelopeError::Cbor)?;
    let written = usize::try_from(writer.position()).map_err(|_| MdocEnvelopeError::Cbor)?;
    if written != length.bytes {
        return Err(MdocEnvelopeError::Cbor);
    }
    Ok(output)
}
