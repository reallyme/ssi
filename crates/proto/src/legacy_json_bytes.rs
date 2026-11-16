// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Serialize, Serializer};
use serde_json::value::RawValue;

use crate::GuardedBytes;

pub(crate) fn serialize_octets<S: Serializer>(
    value: &GuardedBytes,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value.as_slice().serialize(serializer)
}

fn raw_json<E: serde::ser::Error>(value: &GuardedBytes) -> Result<&RawValue, E> {
    // Borrow the framed value to avoid converting numbers or allocation
    // ownership on the way into a legacy canonical JSON document.
    serde_json::from_slice(value).map_err(|_| E::custom("invalid embedded JSON value"))
}

pub(crate) fn serialize_raw_json<S: Serializer>(
    value: &GuardedBytes,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    raw_json::<S::Error>(value)?.serialize(serializer)
}

pub(crate) fn serialize_optional_raw_json<S: Serializer>(
    value: &Option<GuardedBytes>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value
        .as_ref()
        .map(raw_json::<S::Error>)
        .transpose()?
        .serialize(serializer)
}
