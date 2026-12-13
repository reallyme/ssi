// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! WRPRC framing adapter over the shared Codec header decoder.
//!
//! Only definite-length, shortest-form (RFC 8949 section 4.2.1) heads are
//! accepted; indefinite lengths and reserved additional-information values are
//! rejected.

use crate::{RegistrationError, RegistrationErrorReason};

pub(super) struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    pub(super) const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    pub(super) fn peek_major_type(&self) -> Result<Option<u8>, RegistrationError> {
        Ok(self.input.get(self.offset).map(|value| value >> 5))
    }

    pub(super) fn read_tag(&mut self) -> Result<u64, RegistrationError> {
        self.read_expected_argument(6)
    }

    pub(super) fn read_array_length(&mut self) -> Result<usize, RegistrationError> {
        self.read_length(4)
    }

    pub(super) fn read_map_length(&mut self) -> Result<usize, RegistrationError> {
        self.read_length(5)
    }

    pub(super) fn read_byte_string(&mut self) -> Result<&'a [u8], RegistrationError> {
        let length = self.read_length(2)?;
        self.take(length)
    }

    pub(super) fn read_text_string(&mut self) -> Result<&'a str, RegistrationError> {
        let length = self.read_length(3)?;
        let bytes = self.take(length)?;
        core::str::from_utf8(bytes).map_err(|_error| invalid(RegistrationErrorReason::InvalidField))
    }

    pub(super) fn read_unsigned(&mut self) -> Result<u64, RegistrationError> {
        self.read_expected_argument(0)
    }

    pub(super) fn read_integer(&mut self) -> Result<i64, RegistrationError> {
        let (major, value) = self.read_head()?;
        match major {
            0 => i64::try_from(value)
                .map_err(|_error| invalid(RegistrationErrorReason::InvalidField)),
            1 => {
                let magnitude = i64::try_from(value)
                    .map_err(|_error| invalid(RegistrationErrorReason::InvalidField))?;
                (-1_i64)
                    .checked_sub(magnitude)
                    .ok_or_else(|| invalid(RegistrationErrorReason::InvalidField))
            }
            _ => Err(invalid(RegistrationErrorReason::InvalidField)),
        }
    }

    fn read_length(&mut self, expected_major: u8) -> Result<usize, RegistrationError> {
        let value = self.read_expected_argument(expected_major)?;
        usize::try_from(value).map_err(|_error| invalid(RegistrationErrorReason::InputTooLarge))
    }

    fn read_expected_argument(&mut self, expected_major: u8) -> Result<u64, RegistrationError> {
        let (major, value) = self.read_head()?;
        if major != expected_major {
            return Err(invalid(RegistrationErrorReason::InvalidField));
        }
        Ok(value)
    }

    pub(super) fn read_head(&mut self) -> Result<(u8, u64), RegistrationError> {
        use reallyme_codec::cbor::general::{read_header_prefix, ArgumentWidth, MajorType};
        let remaining = self
            .input
            .get(self.offset..)
            .ok_or_else(|| invalid(RegistrationErrorReason::InvalidField))?;
        let header = read_header_prefix(remaining)
            .map_err(|_| invalid(RegistrationErrorReason::InvalidField))?;
        let value = header
            .argument()
            .ok_or_else(|| invalid(RegistrationErrorReason::InvalidField))?;
        // Preferred widths are a WRPRC admission policy; byte interpretation
        // and truncation handling belong exclusively to Codec.
        let preferred = match value {
            0..=23 => ArgumentWidth::Inline,
            24..=255 => ArgumentWidth::One,
            256..=65_535 => ArgumentWidth::Two,
            65_536..=4_294_967_295 => ArgumentWidth::Four,
            _ => ArgumentWidth::Eight,
        };
        if header.argument_width() != preferred {
            return Err(invalid(RegistrationErrorReason::InvalidField));
        }
        let major = match header.major_type() {
            MajorType::Unsigned => 0,
            MajorType::Negative => 1,
            MajorType::Bytes => 2,
            MajorType::Text => 3,
            MajorType::Array => 4,
            MajorType::Map => 5,
            MajorType::Tag => 6,
            MajorType::Simple => 7,
            _ => return Err(invalid(RegistrationErrorReason::InvalidField)),
        };
        self.take(header.received_bytes().len())?;
        Ok((major, value))
    }

    pub(super) fn take(&mut self, length: usize) -> Result<&'a [u8], RegistrationError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| invalid(RegistrationErrorReason::InputTooLarge))?;
        let value = self
            .input
            .get(self.offset..end)
            .ok_or_else(|| invalid(RegistrationErrorReason::InvalidField))?;
        self.offset = end;
        Ok(value)
    }

    pub(super) const fn is_finished(&self) -> bool {
        self.offset == self.input.len()
    }
}

const fn invalid(reason: RegistrationErrorReason) -> RegistrationError {
    RegistrationError::from_reason(reason)
}
