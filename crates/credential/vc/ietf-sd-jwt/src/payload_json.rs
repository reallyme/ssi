// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::LegacySdJwtDisclosure;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::payload::SdJwtDisclosure;

impl Serialize for SdJwtDisclosure {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacySdJwtDisclosure::default()
            .with_salt_b64u(self.salt_b64u.clone())
            .with_key(self.key.clone())
            .with_value(LegacyJsonValue::from_json_value(&self.value))
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SdJwtDisclosure {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacySdJwtDisclosure::deserialize(deserializer)?;
        let value = serde_json::to_value(&*wire.value)
            .map_err(|_| de::Error::custom("invalid disclosure value JSON"))?;
        Ok(Self {
            salt_b64u: wire.salt_b64u.as_ref().to_owned(),
            key: wire.key.as_ref().to_owned(),
            value,
        })
    }
}
