// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Deserializer};

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    // The established JSON type admits an octet. Protobuf uses uint32 for
    // this field, so retain the admission bound before domain validation.
    u8::deserialize(deserializer).map(u32::from)
}
