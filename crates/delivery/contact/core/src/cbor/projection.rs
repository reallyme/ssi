// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use core::marker::PhantomData;

use buffa_types::sensitive::SecretString;
use reallyme_ssi_proto::generated::proto::identity::contact::v1 as pb;
use reallyme_ssi_proto::GuardedBytes;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};
use zeroize::Zeroizing;

use crate::{MAX_CONTACT_FRAME_CBOR_BYTES, MAX_CONTACT_MESSAGE_CBOR_BYTES};

pub(super) struct WireRef<'a, T>(pub(super) &'a T);
pub(super) struct Wire<T>(pub(super) T);

// The v1 CBOR binding follows the protobuf field names and tag order, with
// byte fields represented as arrays of unsigned octets. A single field list
// drives both directions so presence, spelling and order cannot drift.
macro_rules! contact_projection {
    ($message:ty, $limit:expr, $( $field:ident : $format:ident ),+ $(,)?) => {
        impl Serialize for WireRef<'_, $message> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let fields = [$( field_present!(self.0.$field, $format), )+];
                let mut map = serializer.serialize_map(Some(fields.into_iter().filter(|present| *present).count()))?;
                $( write_field!(map, self.0, $field, $format); )+
                map.end()
            }
        }

        impl<'de> Deserialize<'de> for Wire<$message> {
            fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                decoder.deserialize_map(ProjectionVisitor::<$message>(PhantomData)).map(Wire)
            }
        }

        impl<'de> Visitor<'de> for ProjectionVisitor<$message> {
            type Value = $message;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a contact CBOR map")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                // Populate guarded generated fields during deserialization so
                // an error in any later field wipes the material read so far.
                let mut result = <$message>::default();
                $( let mut $field = false; )+
                while let Some(key) = map.next_key::<SecretString>()? {
                    match key.as_ref() {
                        $( stringify!($field) if !$field => {
                            result.$field = read_field!(map, $limit, $format);
                            $field = true;
                        } )+
                        _ => return Err(A::Error::custom("unexpected contact CBOR field")),
                    }
                }
                if $( missing_field!($field, $format) || )+ false {
                    return Err(A::Error::custom("missing contact CBOR field"));
                }
                Ok(result)
            }
        }
    };
}

macro_rules! field_present {
    ($value:expr, optional) => {
        $value.is_some()
    };
    ($value:expr, $format:ident) => {
        true
    };
}

macro_rules! write_field {
    ($map:ident, $value:expr, $field:ident, optional) => {
        if let Some(value) = &$value.$field {
            $map.serialize_entry(stringify!($field), value)?;
        }
    };
    ($map:ident, $value:expr, $field:ident, octets) => {
        $map.serialize_entry(stringify!($field), $value.$field.as_slice())?;
    };
    ($map:ident, $value:expr, $field:ident, scalar) => {
        $map.serialize_entry(stringify!($field), &$value.$field)?;
    };
}

macro_rules! read_field {
    ($map:ident, $limit:expr, octets) => {
        $map.next_value::<Octets<$limit>>()?.0
    };
    ($map:ident, $limit:expr, $format:ident) => {
        $map.next_value()?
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

struct ProjectionVisitor<T>(PhantomData<T>);

contact_projection! {
    pb::ContactMessage, MAX_CONTACT_MESSAGE_CBOR_BYTES,
    version: scalar,
    kind: scalar,
    session_id: octets,
    session_transcript_sha256: octets,
    message_id: scalar,
    content_type: optional,
    created_at: scalar,
    expires_at: scalar,
    payload: octets,
}

contact_projection! {
    pb::ContactFrame, MAX_CONTACT_FRAME_CBOR_BYTES,
    version: scalar,
    session_id: octets,
    message_id: scalar,
    seq: scalar,
    total: scalar,
    chunk: octets,
}

struct Octets<const LIMIT: usize>(GuardedBytes);

impl<'de, const LIMIT: usize> Deserialize<'de> for Octets<LIMIT> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        decoder.deserialize_seq(OctetVisitor::<LIMIT>).map(Self)
    }
}

struct OctetVisitor<const LIMIT: usize>;

impl<'de, const LIMIT: usize> Visitor<'de> for OctetVisitor<LIMIT> {
    type Value = GuardedBytes;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a definite length array of octets")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let length = sequence
            .size_hint()
            .filter(|length| *length <= LIMIT)
            .ok_or_else(|| A::Error::custom("invalid contact octet sequence length"))?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(length)
            .map_err(|_| A::Error::custom("contact octet allocation failed"))?;
        for _ in 0..length {
            bytes.push(
                sequence
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated contact octet sequence"))?,
            );
        }
        Ok(core::mem::take(&mut *bytes).into())
    }
}
