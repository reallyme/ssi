// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TS3 status claims from the exact signed Client Attestation.

use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyClientInstanceStatus, LegacyClientInstanceStatusClaims,
};
use reallyme_ssi_proto::GuardedJsonString;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::jwt::{decode_compact_jwt, CompactJwt};
use crate::validation::validate_public_https_url;
use crate::{OauthError, OauthResult, Reason};

/// The signed WIA revocation reference and its maintenance deadline.
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ClientInstanceStatus {
    exp: i64,
    idx: u64,
    uri: GuardedJsonString,
}

impl<'de> Deserialize<'de> for ClientInstanceStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyClientInstanceStatus::deserialize(deserializer)?;
        Self::from_projection(wire).map_err(serde::de::Error::custom)
    }
}

impl ClientInstanceStatus {
    pub(crate) fn parse(jwt: &CompactJwt) -> OauthResult<Option<Self>> {
        let (_, mut claims, signature): (
            serde::de::IgnoredAny,
            LegacyClientInstanceStatusClaims,
            _,
        ) = decode_compact_jwt(jwt)
            .map_err(|_| OauthError::new(Reason::InvalidClientAttestation))?;
        drop(zeroize::Zeroizing::new(signature));
        let status = claims
            .client_status
            .take()
            .map(Self::from_projection)
            .transpose()?;
        if let Some(status) = status.as_ref() {
            if status.exp <= 0 {
                return Err(OauthError::new(Reason::InvalidClientAttestation));
            }
            validate_public_https_url(status.uri())
                .map_err(|_| OauthError::new(Reason::InvalidClientAttestation))?;
        }
        Ok(status)
    }

    fn from_projection(mut wire: LegacyClientInstanceStatus) -> OauthResult<Self> {
        let mut reference = wire
            .status
            .take()
            .ok_or_else(|| OauthError::new(Reason::InvalidClientAttestation))?;
        let mut list = reference
            .status_list
            .take()
            .ok_or_else(|| OauthError::new(Reason::InvalidClientAttestation))?;
        Ok(Self {
            exp: wire.exp,
            idx: list.idx,
            uri: core::mem::take(&mut list.uri),
        })
    }

    /// Returns the signed revocation maintenance deadline in Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.exp
    }

    /// Returns the exact status-list URL. Fetchers must enforce their DNS
    /// and transport policy before connecting.
    #[must_use]
    pub fn uri(&self) -> &str {
        self.uri.as_ref()
    }

    /// Returns the signed index within the status list.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.idx
    }
}

#[cfg(test)]
#[path = "client_instance_status_tests.rs"]
mod tests;
