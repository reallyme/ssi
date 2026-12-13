// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_ssi_proto::GuardedJsonString;
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::payload::{LocalizedText, ProvidedAttestation, SupervisoryAuthority};
use super::validation::{
    texts, uri_text_owned, validate_certificate_history, validate_entitlements, validate_items,
    validate_policies, MAX_SERVICE_DEPTH,
};
use super::{
    BoundedText, CredentialRequest, IntendedUse, WalletRelyingParty, WalletRelyingPartyService,
    WrpEntitlement,
};
use crate::json::StrictValue;
use crate::{RegistrationError, RegistrationErrorReason};

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RawWalletRelyingParty {
    #[serde(rename = "isPSB")]
    is_psb: Option<bool>,
    supervisory_authority: Option<RawSupervisoryAuthority>,
    trade_name: GuardedJsonString,
    #[serde(rename = "registryURI")]
    registry_uri: GuardedJsonString,
    services: Vec<RawService>,
    #[serde(default)]
    policy: Vec<RawPolicy>,
    provider_type: Option<i64>,
    x5c: Option<GuardedJsonString>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawService {
    service_trade_name: GuardedJsonString,
    service_identifier: GuardedJsonString,
    #[serde(rename = "supportURI")]
    support_uri: Option<GuardedJsonString>,
    email: Option<GuardedJsonString>,
    phone: Option<GuardedJsonString>,
    #[serde(rename = "srvDescription", default)]
    service_descriptions: Vec<Vec<RawLocalizedText>>,
    intended_uses: Vec<RawIntendedUse>,
    #[serde(default)]
    entitlements: Vec<GuardedJsonString>,
    #[serde(default)]
    sub_entitlements: Vec<GuardedJsonString>,
    #[serde(default)]
    provides_attestations: Vec<RawProvidedAttestation>,
    #[serde(default)]
    uses_intermediaries: Vec<RawService>,
    #[serde(default)]
    is_intermediary: bool,
    #[serde(default)]
    served_wrp_services: Vec<GuardedJsonString>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawIntendedUse {
    purpose: Vec<RawLocalizedText>,
    privacy_policy: Vec<RawPolicy>,
    intended_use_identifier: GuardedJsonString,
    created_at: Option<GuardedJsonString>,
    revoked_at: Option<GuardedJsonString>,
    credentials: Vec<RawCredential>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct RawLocalizedText {
    lang: GuardedJsonString,
    content: GuardedJsonString,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawProvidedAttestation {
    format: GuardedJsonString,
    #[serde(rename = "type")]
    kind: GuardedJsonString,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSupervisoryAuthority {
    country: GuardedJsonString,
    name: GuardedJsonString,
    #[serde(default)]
    email: Vec<GuardedJsonString>,
    #[serde(rename = "formURI", default)]
    form_uri: Vec<GuardedJsonString>,
    #[serde(default)]
    phone: Vec<GuardedJsonString>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RawPolicy {
    #[serde(rename = "policyURI")]
    pub(super) policy_uri: GuardedJsonString,
    #[serde(rename = "type")]
    pub(super) kind: GuardedJsonString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawCredential {
    format: GuardedJsonString,
    meta: BTreeMap<GuardedJsonString, StrictValue>,
    claims: Vec<RawClaim>,
}

impl Zeroize for RawCredential {
    fn zeroize(&mut self) {
        self.format.zeroize();
        let metadata = core::mem::take(&mut self.meta);
        for (mut key, mut value) in metadata {
            key.zeroize();
            value.zeroize();
        }
        self.claims.zeroize();
    }
}

impl Drop for RawCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RawCredential {}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawClaim {
    path: GuardedJsonString,
}

impl RawWalletRelyingParty {
    pub(crate) fn validate(mut self) -> Result<WalletRelyingParty, RegistrationError> {
        validate_items(&self.services, true)?;
        validate_items(&self.policy, false)?;
        let mut services = Vec::new();
        services
            .try_reserve_exact(self.services.len())
            .map_err(|_error| {
                RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
            })?;
        for service in core::mem::take(&mut self.services) {
            services.push(service.validate(0)?);
        }
        Ok(WalletRelyingParty {
            is_psb: self.is_psb,
            supervisory_authority: self
                .supervisory_authority
                .take()
                .map(RawSupervisoryAuthority::validate)
                .transpose()?,
            trade_name: Some(BoundedText::try_from_owned(core::mem::take(
                &mut self.trade_name,
            ))?),
            registry_uri: uri_text_owned(core::mem::take(&mut self.registry_uri))?,
            services,
            policy: validate_policies(core::mem::take(&mut self.policy))?,
            provider_type: self.provider_type,
            x5c: self
                .x5c
                .take()
                .map(validate_certificate_history)
                .transpose()?,
            source_profile: crate::ProtocolProfile::Ts5V1_5,
            canonical_source: Vec::new(),
        })
    }
}

impl RawService {
    fn validate(mut self, depth: usize) -> Result<WalletRelyingPartyService, RegistrationError> {
        if depth >= MAX_SERVICE_DEPTH {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::ResourceLimitExceeded,
            ));
        }
        validate_items(&self.intended_uses, true)?;
        validate_items(&self.service_descriptions, false)?;
        validate_items(&self.entitlements, false)?;
        validate_items(&self.sub_entitlements, false)?;
        validate_items(&self.provides_attestations, false)?;
        validate_items(&self.uses_intermediaries, false)?;
        validate_items(&self.served_wrp_services, false)?;
        if self.support_uri.is_none() && self.email.is_none() && self.phone.is_none() {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::MissingField,
            ));
        }
        if self.is_intermediary == self.served_wrp_services.is_empty() {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::SemanticBindingMismatch,
            ));
        }
        if self.is_intermediary && !self.uses_intermediaries.is_empty() {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::SemanticBindingMismatch,
            ));
        }
        let entitlements = validate_entitlements(core::mem::take(&mut self.entitlements))?;
        let provides_attestations_required = entitlements
            .iter()
            .copied()
            .any(WrpEntitlement::provides_wallet_attestations);
        if provides_attestations_required == self.provides_attestations.is_empty() {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::SemanticBindingMismatch,
            ));
        }
        if !self.sub_entitlements.is_empty()
            && !entitlements.contains(&WrpEntitlement::NonQualifiedEaaProvider)
        {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::SemanticBindingMismatch,
            ));
        }
        let sub_entitlements = core::mem::take(&mut self.sub_entitlements)
            .into_iter()
            .map(uri_text_owned)
            .collect::<Result<Vec<_>, RegistrationError>>()?;
        let next_depth = depth.checked_add(1).ok_or_else(|| {
            RegistrationError::from_reason(RegistrationErrorReason::ResourceLimitExceeded)
        })?;
        let mut intermediaries = Vec::new();
        for intermediary in core::mem::take(&mut self.uses_intermediaries) {
            intermediaries.push(intermediary.validate(next_depth)?);
        }
        let mut intended_uses = Vec::new();
        for intended_use in core::mem::take(&mut self.intended_uses) {
            intended_uses.push(intended_use.validate()?);
        }
        let service_descriptions = core::mem::take(&mut self.service_descriptions)
            .into_iter()
            .map(|descriptions| {
                validate_items(&descriptions, true)?;
                descriptions
                    .into_iter()
                    .map(validate_localized_text)
                    .collect::<Result<Vec<_>, RegistrationError>>()
            })
            .collect::<Result<Vec<_>, RegistrationError>>()?;
        Ok(WalletRelyingPartyService {
            service_trade_name: BoundedText::try_from_owned(core::mem::take(
                &mut self.service_trade_name,
            ))?,
            service_identifier: Some(BoundedText::try_from_owned(core::mem::take(
                &mut self.service_identifier,
            ))?),
            support_uri: self.support_uri.take().map(uri_text_owned).transpose()?,
            email: self
                .email
                .take()
                .map(BoundedText::try_from_owned)
                .transpose()?,
            phone: self
                .phone
                .take()
                .map(BoundedText::try_from_owned)
                .transpose()?,
            service_descriptions,
            intended_uses,
            entitlements,
            sub_entitlements,
            provides_attestations: core::mem::take(&mut self.provides_attestations)
                .into_iter()
                .map(|mut value| {
                    Ok(ProvidedAttestation {
                        format: BoundedText::try_from_owned(core::mem::take(&mut value.format))?,
                        kind: BoundedText::try_from_owned(core::mem::take(&mut value.kind))?,
                    })
                })
                .collect::<Result<Vec<_>, RegistrationError>>()?,
            uses_intermediaries: intermediaries,
            is_intermediary: self.is_intermediary,
            served_wrp_services: texts(core::mem::take(&mut self.served_wrp_services))?,
            lifecycle: None,
            profile_specific_material: Vec::new(),
        })
    }
}

impl RawIntendedUse {
    fn validate(mut self) -> Result<IntendedUse, RegistrationError> {
        validate_items(&self.purpose, true)?;
        validate_items(&self.privacy_policy, true)?;
        validate_items(&self.credentials, true)?;
        let purpose = core::mem::take(&mut self.purpose)
            .into_iter()
            .map(validate_localized_text)
            .collect::<Result<Vec<_>, RegistrationError>>()?;
        let credentials = core::mem::take(&mut self.credentials)
            .into_iter()
            .map(RawCredential::validate)
            .collect::<Result<Vec<_>, RegistrationError>>()?;
        let created_time = self
            .created_at
            .as_deref()
            .map(parse_registration_time)
            .transpose()?;
        let revoked_time = self
            .revoked_at
            .as_deref()
            .map(parse_registration_time)
            .transpose()?;
        if matches!((created_time, revoked_time), (Some(created), Some(revoked)) if revoked < created)
        {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidValidityInterval,
            ));
        }
        Ok(IntendedUse {
            purpose,
            privacy_policy: validate_policies(core::mem::take(&mut self.privacy_policy))?,
            intended_use_identifier: BoundedText::try_from_owned(core::mem::take(
                &mut self.intended_use_identifier,
            ))?,
            created_at: self
                .created_at
                .take()
                .map(BoundedText::try_from_owned)
                .transpose()?,
            revoked_at: self
                .revoked_at
                .take()
                .map(BoundedText::try_from_owned)
                .transpose()?,
            credentials,
        })
    }
}

fn parse_registration_time(value: &str) -> Result<OffsetDateTime, RegistrationError> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_error| {
        RegistrationError::from_reason(RegistrationErrorReason::InvalidValidityInterval)
    })
}

impl RawSupervisoryAuthority {
    fn validate(mut self) -> Result<SupervisoryAuthority, RegistrationError> {
        validate_items(&self.email, false)?;
        validate_items(&self.form_uri, false)?;
        validate_items(&self.phone, false)?;
        Ok(SupervisoryAuthority {
            country: BoundedText::try_from_owned(core::mem::take(&mut self.country))?,
            name: BoundedText::try_from_owned(core::mem::take(&mut self.name))?,
            email: texts(core::mem::take(&mut self.email))?,
            form_uri: core::mem::take(&mut self.form_uri)
                .into_iter()
                .map(uri_text_owned)
                .collect::<Result<Vec<_>, RegistrationError>>()?,
            phone: texts(core::mem::take(&mut self.phone))?,
        })
    }
}

fn validate_localized_text(
    mut value: RawLocalizedText,
) -> Result<LocalizedText, RegistrationError> {
    Ok(LocalizedText {
        lang: BoundedText::try_from_owned(core::mem::take(&mut value.lang))?,
        content: BoundedText::try_from_owned(core::mem::take(&mut value.content))?,
    })
}

impl RawCredential {
    pub(super) fn validate(mut self) -> Result<CredentialRequest, RegistrationError> {
        CredentialRequest::try_new(
            core::mem::take(&mut self.format),
            core::mem::take(&mut self.meta),
            core::mem::take(&mut self.claims)
                .into_iter()
                .map(|mut claim| core::mem::take(&mut claim.path))
                .collect(),
        )
    }
}
