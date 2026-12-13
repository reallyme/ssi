// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ContactDeliveryError;
use buffa_types::sensitive::SecretString;
use reallyme_codec::cbor::general::{FloatPolicy, Item, Limits, MajorType, Profile, ValueRef};
use reallyme_ssi_proto::GuardedBytes;
use zeroize::Zeroizing;

pub(super) fn profile() -> Profile {
    Profile::preferred().with_floats(FloatPolicy::Reject)
}

pub(super) fn limits(bytes: usize) -> Result<Limits, ContactDeliveryError> {
    // Legacy octet arrays can have nearly one element per encoded byte. Raise
    // the entry budget explicitly while retaining the contact byte ceiling.
    Limits::default()
        .with_input_bytes(bytes)
        .and_then(|limits| limits.with_output_bytes(bytes))
        .and_then(|limits| limits.with_entries(bytes))
        .and_then(|limits| limits.with_nodes(bytes))
        .and_then(|limits| limits.with_byte_string_bytes(bytes))
        .and_then(|limits| limits.with_text_bytes(bytes))
        .map_err(ContactDeliveryError::from_codec)
}

pub(super) trait Scalar: Sized {
    fn as_cbor(&self) -> ValueRef<'_>;
    fn from_cbor(item: &Item<'_>) -> Result<Self, ContactDeliveryError>;
}
pub(super) fn scalar<T: Scalar>(value: &T) -> ValueRef<'_> {
    value.as_cbor()
}
pub(super) fn read_scalar<T: Scalar>(item: &Item<'_>) -> Result<T, ContactDeliveryError> {
    T::from_cbor(item)
}
impl Scalar for SecretString {
    fn as_cbor(&self) -> ValueRef<'_> {
        ValueRef::Text(self.as_ref())
    }
    fn from_cbor(item: &Item<'_>) -> Result<Self, ContactDeliveryError> {
        Ok(item
            .frame()
            .as_text()
            .map_err(ContactDeliveryError::from_codec)?
            .to_owned()
            .into())
    }
}
impl Scalar for u64 {
    fn as_cbor(&self) -> ValueRef<'_> {
        ValueRef::Unsigned(*self)
    }
    fn from_cbor(item: &Item<'_>) -> Result<Self, ContactDeliveryError> {
        let integer = item
            .frame()
            .integer()
            .map_err(ContactDeliveryError::from_codec)?;
        if integer.is_negative() {
            return Err(ContactDeliveryError::Serialization);
        }
        Ok(integer.argument())
    }
}
impl Scalar for u32 {
    fn as_cbor(&self) -> ValueRef<'_> {
        ValueRef::Unsigned(u64::from(*self))
    }
    fn from_cbor(item: &Item<'_>) -> Result<Self, ContactDeliveryError> {
        Self::try_from(u64::from_cbor(item)?).map_err(|_| ContactDeliveryError::Serialization)
    }
}
pub(super) fn write_octets(bytes: &[u8]) -> Result<Vec<ValueRef<'_>>, ContactDeliveryError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(bytes.len())
        .map_err(|_| ContactDeliveryError::Serialization)?;
    values.extend(
        bytes
            .iter()
            .map(|byte| ValueRef::Unsigned(u64::from(*byte))),
    );
    Ok(values)
}
pub(super) fn read_octets(
    item: &Item<'_>,
    limit: usize,
) -> Result<GuardedBytes, ContactDeliveryError> {
    if item.frame().header().major_type() != MajorType::Array {
        return Err(ContactDeliveryError::Serialization);
    }
    let length = item
        .frame()
        .header()
        .argument()
        .ok_or(ContactDeliveryError::Serialization)?;
    let length = usize::try_from(length).map_err(|_| ContactDeliveryError::Serialization)?;
    if length > limit {
        return Err(ContactDeliveryError::Serialization);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| ContactDeliveryError::Serialization)?;
    for value in item.children().map_err(ContactDeliveryError::from_codec)? {
        let value = value.map_err(ContactDeliveryError::from_codec)?;
        let byte = u8::try_from(u64::from_cbor(&value)?)
            .map_err(|_| ContactDeliveryError::Serialization)?;
        bytes.push(byte);
    }
    if bytes.len() != length {
        return Err(ContactDeliveryError::Serialization);
    }
    Ok(core::mem::take(&mut *bytes).into())
}
