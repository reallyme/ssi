// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt::{Debug, Formatter};

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    BoundedText, PolicyReference, ProtocolProfile, RawWalletRelyingParty,
    RawWalletRelyingPartyV1_6, SupervisoryAuthority, WalletRelyingPartyService,
};
use crate::json::deserialize_strict;
use crate::RegistrationError;

include!("generated/parse_relying_party_models_api.rs");

include!("generated/parse_relying_party_methods_api.rs");

impl WalletRelyingParty {
    fn from_json_impl(input: &[u8]) -> Result<Self, RegistrationError> {
        let raw: RawWalletRelyingParty = deserialize_strict(input)?;
        raw.validate()
    }

    fn from_json_for_profile_impl(
        profile: ProtocolProfile,
        input: &[u8],
    ) -> Result<Self, RegistrationError> {
        match profile {
            ProtocolProfile::Ts5V1_5 | ProtocolProfile::EuReferenceLegacyV0_2_2 => {
                Self::from_json(input)
            }
            ProtocolProfile::Ts5V1_6 => {
                let raw: RawWalletRelyingPartyV1_6 = deserialize_strict(input)?;
                raw.validate()
            }
        }
    }

    const fn source_profile_impl(&self) -> ProtocolProfile {
        self.source_profile
    }

    pub(crate) fn canonical_source(&self) -> &[u8] {
        &self.canonical_source
    }

    const fn is_public_sector_body_impl(&self) -> Option<bool> {
        self.is_psb
    }

    const fn supervisory_authority_impl(&self) -> Option<&SupervisoryAuthority> {
        self.supervisory_authority.as_ref()
    }

    fn services_impl(&self) -> &[WalletRelyingPartyService] {
        &self.services
    }

    fn trade_name_impl(&self) -> &str {
        self.trade_name.as_ref().map_or("", BoundedText::expose)
    }

    fn registered_trade_name_impl(&self) -> Option<&str> {
        self.trade_name.as_ref().map(BoundedText::expose)
    }

    fn registry_uri_impl(&self) -> &str {
        self.registry_uri.expose()
    }

    fn policy_impl(&self) -> &[PolicyReference] {
        &self.policy
    }

    const fn provider_type_impl(&self) -> Option<i64> {
        self.provider_type
    }

    fn certificate_history_impl(&self) -> Option<&str> {
        self.x5c.as_ref().map(BoundedText::expose)
    }
}

impl Debug for WalletRelyingParty {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("WalletRelyingParty")
            .field("trade_name", &"<redacted>")
            .field("registry_uri", &"<redacted>")
            .field("services", &self.services.len())
            .finish()
    }
}
