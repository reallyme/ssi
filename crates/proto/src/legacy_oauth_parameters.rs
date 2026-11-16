// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Inline, MessageField};
use serde::{Deserialize, Deserializer};

use crate::generated::legacy_oauth::LegacyAdditionalAuthorizationParameters;

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<
    MessageField<
        LegacyAdditionalAuthorizationParameters,
        Inline<LegacyAdditionalAuthorizationParameters>,
    >,
    D::Error,
> {
    // The original map required an object when present. Decode the generated
    // record directly so a null message cannot be treated as an absent map.
    LegacyAdditionalAuthorizationParameters::deserialize(deserializer).map(Into::into)
}
