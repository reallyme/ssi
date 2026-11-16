// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_siop::{LegacySiopIdTokenClaims, LegacySiopSubjectJwk};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{SiopIdTokenClaims, SiopSubjectJwk};

impl Serialize for SiopIdTokenClaims {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut claims = LegacySiopIdTokenClaims::default()
            .with_iss(self.iss.clone())
            .with_sub(self.sub.clone())
            .with_nonce(self.nonce.clone())
            .with_iat(self.iat)
            .with_exp(self.exp);
        claims.aud = self.aud.iter().cloned().map(Into::into).collect();
        claims.azp = self.azp.clone().map(Into::into);
        if let Some(key) = &self.sub_jwk {
            claims = claims.with_sub_jwk(LegacySiopSubjectJwk::from(key));
        }
        claims.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SiopIdTokenClaims {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // The generated owner protects all fields until the complete record
        // succeeds. Construct the public domain value only after that point.
        let claims = LegacySiopIdTokenClaims::deserialize(deserializer)?;
        Ok(Self {
            iss: claims.iss.as_ref().to_owned(),
            sub: claims.sub.as_ref().to_owned(),
            aud: claims
                .aud
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
            azp: claims.azp.as_deref().map(str::to_owned),
            nonce: claims.nonce.as_ref().to_owned(),
            iat: claims.iat,
            exp: claims.exp,
            sub_jwk: claims.sub_jwk.as_option().map(Into::into),
        })
    }
}

impl From<&SiopSubjectJwk> for LegacySiopSubjectJwk {
    fn from(key: &SiopSubjectJwk) -> Self {
        let mut projection = Self::default()
            .with_kty(key.kty.clone())
            .with_crv(key.crv.clone())
            .with_x(key.x.clone());
        projection.y = key.y.clone().map(Into::into);
        projection
    }
}

impl From<&LegacySiopSubjectJwk> for SiopSubjectJwk {
    fn from(key: &LegacySiopSubjectJwk) -> Self {
        Self {
            kty: key.kty.as_ref().to_owned(),
            crv: key.crv.as_ref().to_owned(),
            x: key.x.as_ref().to_owned(),
            y: key.y.as_deref().map(str::to_owned),
        }
    }
}

impl Serialize for SiopSubjectJwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacySiopSubjectJwk::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SiopSubjectJwk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        LegacySiopSubjectJwk::deserialize(deserializer).map(|key| (&key).into())
    }
}
