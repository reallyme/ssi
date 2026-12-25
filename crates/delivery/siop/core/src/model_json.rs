// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_siop::{LegacySiopIdTokenClaims, LegacySiopSubjectJwk};

use super::{SiopIdTokenClaims, SiopSubjectJwk};

impl From<&SiopIdTokenClaims> for LegacySiopIdTokenClaims {
    fn from(value: &SiopIdTokenClaims) -> Self {
        let mut claims = LegacySiopIdTokenClaims::default()
            .with_iss(value.iss.clone())
            .with_sub(value.sub.clone())
            .with_nonce(value.nonce.clone())
            .with_iat(value.iat)
            .with_exp(value.exp);
        claims.aud = value.aud.iter().cloned().map(Into::into).collect();
        claims.azp = value.azp.clone().map(Into::into);
        if let Some(key) = &value.sub_jwk {
            claims = claims.with_sub_jwk(LegacySiopSubjectJwk::from(key));
        }
        claims
    }
}

impl From<&LegacySiopIdTokenClaims> for SiopIdTokenClaims {
    fn from(claims: &LegacySiopIdTokenClaims) -> Self {
        Self {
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
        }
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
