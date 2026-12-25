// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TS3 status claims from the exact signed Client Attestation.

use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyClientInstanceStatus, LegacyClientInstanceStatusClaims,
};
use reallyme_ssi_proto::GuardedJsonString;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::jwt::{decode_compact_jwt, CompactJwt};
use crate::validation::validate_public_https_url;
use crate::{OauthError, OauthResult, Reason};

include!("generated/client_instance_status_models_api.rs");

include!("generated/client_instance_status_methods_api.rs");

impl ClientInstanceStatus {
    pub(crate) fn parse(jwt: &CompactJwt) -> OauthResult<Option<Self>> {
        let (_, mut claims, signature): (
            reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue,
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

    const fn expires_at_impl(&self) -> i64 {
        self.exp
    }

    fn uri_impl(&self) -> &str {
        self.uri.as_ref()
    }

    const fn index_impl(&self) -> u64 {
        self.idx
    }
}

#[cfg(test)]
#[path = "client_instance_status_tests.rs"]
mod tests;
