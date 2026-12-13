// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::legacy_oauth::LegacyDpopHeader;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use super::DpopHeader;

impl Serialize for DpopHeader {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyDpopHeader::default()
            .with_typ(self.typ.clone())
            .with_alg(self.alg.clone())
            .with_jwk(LegacyJsonValue::from_json_value(&self.jwk))
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DpopHeader {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyDpopHeader::deserialize(deserializer)?;
        // The complete generated graph has decoded before the legacy public
        // DOM is created. No later fallible decode can strand a partial DOM.
        let jwk = serde_json::to_value(&*wire.jwk)
            .map_err(|_| de::Error::custom("invalid proof key JSON"))?;
        Ok(Self {
            typ: wire.typ.as_ref().to_owned(),
            alg: wire.alg.as_ref().to_owned(),
            jwk,
        })
    }
}
