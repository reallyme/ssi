// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Map the legacy JSON API through schema-generated, wipe-owning records.
//!
//! The ISO CBOR codec remains separate. Decode into guarded generated fields
//! before validation or domain allocation, including on incomplete input.

use buffa::{Inline, Message, MessageField};
use reallyme_ssi_proto::generated::legacy_mdoc as wire;
use serde::{de::DeserializeOwned, Serialize};

#[derive(Debug, thiserror::Error)]
enum MdocJsonErrorReason {
    #[error("missing mdoc JSON field")]
    MissingField,
    #[error("invalid mdoc status reference")]
    InvalidStatus(#[from] crate::MdocEnvelopeError),
}

trait Projection: Sized {
    type Wire: Message + Serialize + DeserializeOwned;
    fn to_wire(&self) -> Self::Wire;
    fn from_wire(wire: &Self::Wire) -> Result<Self, MdocJsonErrorReason>;
}

macro_rules! json_adapter {
    ($native:ty) => {
        impl serde::Serialize for $native {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serde::Serialize::serialize(&<Self as Projection>::to_wire(self), serializer)
            }
        }
        impl<'de> serde::Deserialize<'de> for $native {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                let wire =
                    <<Self as Projection>::Wire as serde::Deserialize<'de>>::deserialize(decoder)?;
                <Self as Projection>::from_wire(&wire).map_err(serde::de::Error::custom)
            }
        }
    };
}

#[cfg(feature = "mdoc-crypto")]
mod project_issuance;
mod project_model;
mod project_presentation;
mod project_status;

fn required<T: Message>(field: &MessageField<T, Inline<T>>) -> Result<&T, MdocJsonErrorReason> {
    field.as_option().ok_or(MdocJsonErrorReason::MissingField)
}

fn message<T: Projection>(value: &T) -> MessageField<T::Wire, Inline<T::Wire>> {
    value.to_wire().into()
}

fn optional<T: Projection>(value: Option<&T>) -> MessageField<T::Wire, Inline<T::Wire>> {
    value
        .map(T::to_wire)
        .map_or_else(MessageField::none, Into::into)
}

fn from_optional<T: Projection>(
    field: &MessageField<T::Wire, Inline<T::Wire>>,
) -> Result<Option<T>, MdocJsonErrorReason> {
    field.as_option().map(T::from_wire).transpose()
}

fn octets(bytes: &[u8]) -> MessageField<wire::Octets, Inline<wire::Octets>> {
    wire::Octets::default().with_value(bytes.to_vec()).into()
}

fn optional_octets(bytes: Option<&[u8]>) -> MessageField<wire::Octets, Inline<wire::Octets>> {
    bytes.map_or_else(MessageField::none, octets)
}

fn from_optional_octets(
    field: &MessageField<wire::Octets, Inline<wire::Octets>>,
) -> Option<Vec<u8>> {
    field.as_option().map(|bytes| bytes.value.to_vec())
}
