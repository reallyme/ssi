// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Map the legacy JSON API through schema-generated, wipe-owning records.
//!
//! The ISO CBOR codec remains separate. Decode into guarded generated fields
//! before validation or domain allocation, including on incomplete input.

use crate::{MdocEnvelopeError, MdocInvalidInputReason};
use buffa::{Inline, Message, MessageField};
use reallyme_ssi_proto::generated::legacy_mdoc as wire;

#[cfg(feature = "mdoc-crypto")]
mod project_issuance;
mod project_model;
mod project_presentation;
mod project_status;

fn required<T: Message>(field: &MessageField<T, Inline<T>>) -> Result<&T, MdocEnvelopeError> {
    field.as_option().ok_or(MdocEnvelopeError::InvalidInput(
        MdocInvalidInputReason::MissingProjectionField,
    ))
}

fn message<'a, T, W: Message + From<&'a T>>(value: &'a T) -> MessageField<W, Inline<W>> {
    W::from(value).into()
}

fn optional<'a, T, W: Message + From<&'a T>>(value: Option<&'a T>) -> MessageField<W, Inline<W>> {
    value.map_or_else(MessageField::none, message)
}

fn from_optional<'a, T, W: Message>(
    field: &'a MessageField<W, Inline<W>>,
) -> Result<Option<T>, MdocEnvelopeError>
where
    T: TryFrom<&'a W, Error = MdocEnvelopeError>,
{
    field.as_option().map(T::try_from).transpose()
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
