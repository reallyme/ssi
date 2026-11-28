// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! CRL schema traversal over the shared DER framing and value validators.

use reallyme_codec::{
    der::{decode_der, DerLimits},
    tlv::{frame_exact, frame_prefix, Frame, Limits, Options, Profile},
};

use super::{parse::MAX_CRL_DER_BYTES, CrlError};

#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub(super) enum Tag {
    Boolean,
    Integer,
    BitString,
    OctetString,
    ObjectIdentifier,
    Enumerated,
    Sequence,
    UtcTime,
    GeneralizedTime,
    ContextSpecific { number: u8, constructed: bool },
    Other,
}

pub(super) struct CrlDerValue<'a>(Frame<'a>);

impl<'a> CrlDerValue<'a> {
    pub(super) fn from_der(input: &'a [u8]) -> Result<Self, CrlError> {
        Self::admit(frame_exact(input, &options()?).map_err(|_| CrlError::InvalidCrl)?)
    }

    fn admit(frame: Frame<'a>) -> Result<Self, CrlError> {
        let value = Self(frame);
        // TLV owns canonical tag/length framing. Typed DER owns canonical
        // primitive contents; CRL-specific context tags and Time policy stay
        // with the schema traversal rather than a second ASN.1 parser.
        match value.tag() {
            Tag::Boolean => {
                decode_der(value.encoded(), DerLimits::default(), |reader| {
                    reader.read_boolean()
                })
                .map_err(|_| CrlError::InvalidCrl)?;
            }
            Tag::Integer => {
                decode_der(value.encoded(), DerLimits::default(), |reader| {
                    reader.read_integer()
                })
                .map_err(|_| CrlError::InvalidCrl)?;
            }
            Tag::ObjectIdentifier => {
                decode_der(value.encoded(), DerLimits::default(), |reader| {
                    reader.read_object_identifier()
                })
                .map_err(|_| CrlError::InvalidCrl)?;
            }
            Tag::BitString => {
                decode_der(value.encoded(), DerLimits::default(), |reader| {
                    reader.read_bit_string()
                })
                .map_err(|_| CrlError::InvalidCrl)?;
            }
            _ => {}
        }
        Ok(value)
    }

    pub(super) fn tag(&self) -> Tag {
        match self.0.header().identifier_bytes() {
            [0x01] => Tag::Boolean,
            [0x02] => Tag::Integer,
            [0x03] => Tag::BitString,
            [0x04] => Tag::OctetString,
            [0x06] => Tag::ObjectIdentifier,
            [0x0a] => Tag::Enumerated,
            [0x30] => Tag::Sequence,
            [0x17] => Tag::UtcTime,
            [0x18] => Tag::GeneralizedTime,
            [byte @ 0x80..=0x9e] => Tag::ContextSpecific {
                number: byte & 0x1f,
                constructed: false,
            },
            [byte @ 0xa0..=0xbe] => Tag::ContextSpecific {
                number: byte & 0x1f,
                constructed: true,
            },
            _ => Tag::Other,
        }
    }

    pub(super) fn value(&self) -> &'a [u8] {
        self.0.value_bytes()
    }

    pub(super) fn encoded(&self) -> &'a [u8] {
        self.0.received_bytes()
    }
}

pub(super) struct CrlDerReader<'a> {
    remaining: &'a [u8],
}

impl<'a> CrlDerReader<'a> {
    pub(super) fn new(input: &'a [u8]) -> Result<Self, CrlError> {
        if input.len() > MAX_CRL_DER_BYTES {
            return Err(CrlError::TooLarge);
        }
        Ok(Self { remaining: input })
    }

    pub(super) fn is_finished(&self) -> bool {
        self.remaining.is_empty()
    }

    pub(super) fn read(&mut self) -> Result<CrlDerValue<'a>, CrlError> {
        let (frame, remainder) =
            frame_prefix(self.remaining, &options()?).map_err(|_| CrlError::InvalidCrl)?;
        let value = CrlDerValue::admit(frame)?;
        self.remaining = remainder;
        Ok(value)
    }

    pub(super) fn peek(&self) -> Result<Tag, CrlError> {
        let (frame, _) =
            frame_prefix(self.remaining, &options()?).map_err(|_| CrlError::InvalidCrl)?;
        Ok(CrlDerValue(frame).tag())
    }

    pub(super) fn read_encoded(&mut self) -> Result<&'a [u8], CrlError> {
        Ok(self.read()?.encoded())
    }

    pub(super) fn finish(self) -> Result<(), CrlError> {
        if self.is_finished() {
            Ok(())
        } else {
            Err(CrlError::InvalidCrl)
        }
    }
}

fn options() -> Result<Options, CrlError> {
    let limit = u64::try_from(MAX_CRL_DER_BYTES).map_err(|_| CrlError::TooLarge)?;
    Ok(Options::default()
        .with_profile(Profile::CODEC_TLV_PROFILE_ASN1_DER_FRAMING)
        .with_limits(Limits::default().with_input_bytes(limit)))
}

#[cfg(test)]
#[path = "read_crl_der_tests.rs"]
mod tests;
