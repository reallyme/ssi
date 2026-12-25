// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{BoundedText, IntendedUse, LocalizedText, ProvidedAttestation, WrpEntitlement};

#[path = "describe_service/json.rs"]
mod json;

include!("generated/describe_service_models_api.rs");

include!("generated/describe_service_methods_api.rs");

impl WalletRelyingPartyService {
    fn service_trade_name_impl(&self) -> &str {
        self.service_trade_name.expose()
    }

    fn service_identifier_impl(&self) -> &str {
        self.service_identifier
            .as_ref()
            .map_or("", BoundedText::expose)
    }

    fn registered_service_identifier_impl(&self) -> Option<&str> {
        self.service_identifier.as_ref().map(BoundedText::expose)
    }

    fn support_uri_impl(&self) -> Option<&str> {
        self.support_uri.as_ref().map(BoundedText::expose)
    }

    fn email_impl(&self) -> Option<&str> {
        self.email.as_ref().map(BoundedText::expose)
    }

    fn phone_impl(&self) -> Option<&str> {
        self.phone.as_ref().map(BoundedText::expose)
    }

    fn service_descriptions_impl(&self) -> &[Vec<LocalizedText>] {
        &self.service_descriptions
    }

    fn intended_uses_impl(&self) -> &[IntendedUse] {
        &self.intended_uses
    }

    fn entitlements_impl(&self) -> &[WrpEntitlement] {
        &self.entitlements
    }

    fn sub_entitlements_impl(&self) -> &[BoundedText] {
        &self.sub_entitlements
    }

    fn provides_attestations_impl(&self) -> &[ProvidedAttestation] {
        &self.provides_attestations
    }

    fn uses_intermediaries_impl(&self) -> &[WalletRelyingPartyService] {
        &self.uses_intermediaries
    }

    const fn is_intermediary_impl(&self) -> bool {
        self.is_intermediary
    }

    fn served_wrp_services_impl(&self) -> &[BoundedText] {
        &self.served_wrp_services
    }

    const fn registration_status_impl(&self) -> Option<ServiceRegistrationStatus> {
        match &self.lifecycle {
            Some(lifecycle) => Some(lifecycle.status),
            None => None,
        }
    }

    fn is_active_at_impl(&self, time: OffsetDateTime) -> bool {
        self.lifecycle.as_ref().is_none_or(|lifecycle| {
            lifecycle.status == ServiceRegistrationStatus::Active
                && super::parse_iso_calendar_date(lifecycle.created_at.expose())
                    .is_ok_and(|created| created.midnight().assume_utc() <= time)
        })
    }

    fn profile_specific_material_impl(&self) -> &[u8] {
        &self.profile_specific_material
    }
}
