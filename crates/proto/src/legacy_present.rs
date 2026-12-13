// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Optional legacy members distinguish absence from a forbidden explicit null.

use buffa::{Inline, Message, MessageField};
use serde::{Deserialize, Deserializer};

pub(crate) fn deserialize_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

pub(crate) fn deserialize_message<'de, D, T>(
    deserializer: D,
) -> Result<MessageField<T, Inline<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Message + Deserialize<'de>,
{
    T::deserialize(deserializer).map(MessageField::some)
}
