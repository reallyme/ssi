// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_token_status::{
    LegacyTokenStatusListClaims, LegacyTokenStatusListPayload,
};

use super::{
    TokenStatusListClaims, TokenStatusListError, TokenStatusListInvalidReason,
    TokenStatusListPayload, TokenStatusListProfile,
};

impl From<&TokenStatusListPayload> for LegacyTokenStatusListPayload {
    fn from(payload: &TokenStatusListPayload) -> Self {
        let mut projection = Self::default()
            .with_bits(u32::from(payload.bits))
            .with_lst(payload.lst.clone());
        projection.aggregation_uri = payload.aggregation_uri.clone().map(Into::into);
        projection
    }
}

impl TryFrom<&LegacyTokenStatusListPayload> for TokenStatusListPayload {
    type Error = TokenStatusListError;

    fn try_from(value: &LegacyTokenStatusListPayload) -> Result<Self, Self::Error> {
        let bits = u8::try_from(value.bits)
            .map_err(|_| Self::Error::InvalidInput(TokenStatusListInvalidReason::InvalidBits))?;
        Ok(Self {
            bits,
            lst: value.lst.as_ref().to_owned(),
            aggregation_uri: value.aggregation_uri.as_deref().map(str::to_owned),
        })
    }
}

impl From<&TokenStatusListClaims> for LegacyTokenStatusListClaims {
    fn from(claims: &TokenStatusListClaims) -> Self {
        let mut projection = Self::default()
            .with_sub(claims.sub.clone())
            .with_iat(claims.iat)
            .with_status_list(LegacyTokenStatusListPayload::from(&claims.status_list));
        projection.exp = claims.exp;
        projection.ttl = claims.ttl;
        projection
    }
}

impl TryFrom<&LegacyTokenStatusListClaims> for TokenStatusListClaims {
    type Error = TokenStatusListError;

    fn try_from(projection: &LegacyTokenStatusListClaims) -> Result<Self, Self::Error> {
        let status = projection
            .status_list
            .as_option()
            .ok_or(Self::Error::InvalidInput(
                TokenStatusListInvalidReason::InvalidCompressedList,
            ))?;
        // Complete all fallible conversion before copying identifying claims.
        let status_list = TokenStatusListPayload::try_from(status)?;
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
