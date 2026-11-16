// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_token_status::{
    LegacyTokenStatusListClaims, LegacyTokenStatusListPayload,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use super::{TokenStatusListClaims, TokenStatusListPayload, TokenStatusListProfile};

impl From<&TokenStatusListPayload> for LegacyTokenStatusListPayload {
    fn from(payload: &TokenStatusListPayload) -> Self {
        let mut projection = Self::default()
            .with_bits(u32::from(payload.bits))
            .with_lst(payload.lst.clone());
        projection.aggregation_uri = payload.aggregation_uri.clone().map(Into::into);
        projection
    }
}

fn payload_from_projection<E: de::Error>(
    value: &LegacyTokenStatusListPayload,
) -> Result<TokenStatusListPayload, E> {
    Ok(TokenStatusListPayload {
        bits: u8::try_from(value.bits).map_err(|_| E::custom("invalid status bit width"))?,
        lst: value.lst.as_ref().to_owned(),
        aggregation_uri: value.aggregation_uri.as_deref().map(str::to_owned),
    })
}

impl Serialize for TokenStatusListPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyTokenStatusListPayload::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TokenStatusListPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        payload_from_projection(&LegacyTokenStatusListPayload::deserialize(deserializer)?)
    }
}

impl Serialize for TokenStatusListClaims {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut projection = LegacyTokenStatusListClaims::default()
            .with_sub(self.sub.clone())
            .with_iat(self.iat)
            .with_status_list(LegacyTokenStatusListPayload::from(&self.status_list));
        projection.exp = self.exp;
        projection.ttl = self.ttl;
        projection.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TokenStatusListClaims {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let projection = LegacyTokenStatusListClaims::deserialize(deserializer)?;
        let status = projection
            .status_list
            .as_option()
            .ok_or_else(|| de::Error::custom("status list payload is required"))?;
        // Complete all fallible conversion before copying identifying claims.
        let status_list = payload_from_projection(status)?;
        Ok(Self {
            profile: TokenStatusListProfile::default(),
            sub: projection.sub.as_ref().to_owned(),
            iat: projection.iat,
            exp: projection.exp,
            ttl: projection.ttl,
            status_list,
        })
    }
}
