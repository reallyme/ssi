// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::{encode, validate_exact, EncodedCbor, MapEntry, ValueRef};
use reallyme_ssi_proto::generated::proto::identity::contact::v1 as pb;

use super::fields::{limits, profile, read_octets, read_scalar, scalar, write_octets};
use crate::{ContactDeliveryError, MAX_CONTACT_FRAME_CBOR_BYTES, MAX_CONTACT_MESSAGE_CBOR_BYTES};

pub(super) trait Projection: Default {
    fn encode(
        &self,
        limit: usize,
        limit_error: ContactDeliveryError,
    ) -> Result<EncodedCbor, ContactDeliveryError>;
    fn decode(bytes: &[u8], limit: usize) -> Result<Self, ContactDeliveryError>;
}

// The descriptor supplies names, presence and field order. Only projection
// into the shared data model belongs here; Codec owns framing, preferred
// widths, duplicate detection, resource budgets and wiping output.
macro_rules! contact_projection {
    ($message:ty, $limit:expr, $( $field:ident : $format:ident ),+ $(,)?) => {
        impl Projection for $message {
            fn encode(&self, limit: usize, limit_error: ContactDeliveryError) -> Result<EncodedCbor, ContactDeliveryError> {
                $( let $field = prepare_field!(self.$field, $format); )+
                let count = [$(stringify!($field)),+].len();
                let mut entries = Vec::new();
                entries.try_reserve_exact(count).map_err(|_| ContactDeliveryError::Serialization)?;
                $( write_field!(entries, self, $field, $format); )+
                let encoded = encode(&ValueRef::Map(&entries), profile(), limits(limit)?)
                    .map_err(|error| {
                        if error.reason() == reallyme_codec::cbor::general::ErrorReason::OutputLimit {
                            ContactDeliveryError::from_codec_with_context(error, limit_error)
                        } else { ContactDeliveryError::from_codec(error) }
                    });
                encoded
            }

            fn decode(bytes: &[u8], limit: usize) -> Result<Self, ContactDeliveryError> {
                let item = validate_exact(bytes, profile(), limits(limit)?)
                    .map_err(ContactDeliveryError::from_codec)?;
                if item.frame().header().major_type() != reallyme_codec::cbor::general::MajorType::Map {
                    return Err(ContactDeliveryError::Serialization);
                }
                let mut result = Self::default();
                $( let mut $field = false; )+
                let mut fields = item.children().map_err(ContactDeliveryError::from_codec)?;
                while let Some(key) = fields.next() {
                    let key = key.map_err(ContactDeliveryError::from_codec)?;
                    let name = key.frame().as_text().map_err(ContactDeliveryError::from_codec)?;
                    let value = fields.next().ok_or(ContactDeliveryError::Serialization)?
                        .map_err(ContactDeliveryError::from_codec)?;
                    match name {
                        $( stringify!($field) if !$field => {
                            result.$field = read_field!(&value, $limit, $format);
                            $field = true;
                        } )+
                        _ => return Err(ContactDeliveryError::Serialization),
                    }
                }
                if $( missing_field!($field, $format) || )+ false {
                    return Err(ContactDeliveryError::Serialization);
                }
                Ok(result)
            }
        }
    };
}

macro_rules! prepare_field {
    ($value:expr, octets) => {
        write_octets($value.as_slice())?
    };
    ($value:expr, $format:ident) => {
        ()
    };
}
macro_rules! write_field {
    ($entries:ident, $value:expr, $field:ident, optional) => {
        let _ = &$field;
        if let Some(value) = &$value.$field {
            $entries.push(MapEntry::new(
                ValueRef::Text(stringify!($field)),
                scalar(value),
            ));
        }
    };
    ($entries:ident, $value:expr, $field:ident, octets) => {
        $entries.push(MapEntry::new(
            ValueRef::Text(stringify!($field)),
            ValueRef::Array(&$field),
        ));
    };
    ($entries:ident, $value:expr, $field:ident, scalar) => {
        let _ = &$field;
        $entries.push(MapEntry::new(
            ValueRef::Text(stringify!($field)),
            scalar(&$value.$field),
        ));
    };
}
macro_rules! read_field {
    ($value:expr, $limit:expr, octets) => {
        read_octets($value, $limit)?
    };
    ($value:expr, $limit:expr, optional) => {
        Some(read_scalar($value)?)
    };
    ($value:expr, $limit:expr, scalar) => {
        read_scalar($value)?
    };
}
macro_rules! missing_field {
    ($seen:ident, optional) => {
        false
    };
    ($seen:ident, $format:ident) => {
        !$seen
    };
}
include!("contact_projection.rs");
