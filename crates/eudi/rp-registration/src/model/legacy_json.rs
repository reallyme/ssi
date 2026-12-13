// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validated domain values project into the sole schema-owned wire records.

use reallyme_ssi_proto::generated::legacy_registration as wire;
use reallyme_ssi_proto::GuardedJsonString;
use serde::{Serialize, Serializer};

use super::{
    BoundedText, ClaimPath, CredentialMetadata, CredentialRequest, DcSdJwtMetadata, IntendedUse,
    LocalizedText, MsoMdocMetadata, PolicyReference, ProvidedAttestation, SupervisoryAuthority,
    WalletRelyingParty, WalletRelyingPartyService,
};

fn optional_text(value: &Option<BoundedText>) -> Option<GuardedJsonString> {
    value.as_ref().map(|value| value.expose().into())
}

impl From<&WalletRelyingParty> for wire::LegacyWalletRelyingParty {
    fn from(value: &WalletRelyingParty) -> Self {
        Self {
            is_psb: value.is_psb,
            supervisory_authority: value
                .supervisory_authority
                .as_ref()
                .map(wire::LegacySupervisoryAuthority::from)
                .into(),
            trade_name: optional_text(&value.trade_name),
            registry_uri: value.registry_uri.expose().into(),
            services: value
                .services
                .iter()
                .map(wire::LegacyWalletRelyingPartyService::from)
                .collect(),
            policy: value
                .policy
                .iter()
                .map(wire::LegacyPolicyReference::from)
                .collect(),
            provider_type: value.provider_type,
            x5c: optional_text(&value.x5c),
        }
    }
}

impl From<&WalletRelyingPartyService> for wire::LegacyWalletRelyingPartyService {
    fn from(value: &WalletRelyingPartyService) -> Self {
        Self {
            service_trade_name: value.service_trade_name.expose().into(),
            service_identifier: optional_text(&value.service_identifier),
            support_uri: optional_text(&value.support_uri),
            email: optional_text(&value.email),
            phone: optional_text(&value.phone),
            service_descriptions: value
                .service_descriptions
                .iter()
                .map(|values| wire::LegacyLocalizedTextList {
                    values: values.iter().map(wire::LegacyLocalizedText::from).collect(),
                })
                .collect(),
            intended_uses: value
                .intended_uses
                .iter()
                .map(wire::LegacyIntendedUse::from)
                .collect(),
            entitlements: value
                .entitlements
                .iter()
                .map(|value| value.to_projection().into())
                .collect(),
            sub_entitlements: value
                .sub_entitlements
                .iter()
                .map(|value| value.expose().into())
                .collect(),
            provides_attestations: value
                .provides_attestations
                .iter()
                .map(wire::LegacyProvidedAttestation::from)
                .collect(),
            uses_intermediaries: value
                .uses_intermediaries
                .iter()
                .map(wire::LegacyWalletRelyingPartyService::from)
                .collect(),
            is_intermediary: value.is_intermediary,
            served_wrp_services: value
                .served_wrp_services
                .iter()
                .map(|value| value.expose().into())
                .collect(),
            lifecycle: value
                .lifecycle
                .as_ref()
                .map(|value| value.to_projection())
                .into(),
        }
    }
}

impl From<&IntendedUse> for wire::LegacyIntendedUse {
    fn from(value: &IntendedUse) -> Self {
        Self {
            purpose: value
                .purpose
                .iter()
                .map(wire::LegacyLocalizedText::from)
                .collect(),
            privacy_policy: value
                .privacy_policy
                .iter()
                .map(wire::LegacyPolicyReference::from)
                .collect(),
            intended_use_identifier: value.intended_use_identifier.expose().into(),
            created_at: optional_text(&value.created_at),
            revoked_at: optional_text(&value.revoked_at),
            credentials: value
                .credentials
                .iter()
                .map(wire::LegacyCredentialRequest::from)
                .collect(),
        }
    }
}

impl From<&CredentialRequest> for wire::LegacyCredentialRequest {
    fn from(value: &CredentialRequest) -> Self {
        Self {
            format: value.format().into(),
            meta: wire::CredentialMetadata::from(value.metadata()).into(),
            claims: value
                .claims()
                .iter()
                .map(wire::LegacyClaimPath::from)
                .collect(),
        }
    }
}

impl From<&LocalizedText> for wire::LegacyLocalizedText {
    fn from(value: &LocalizedText) -> Self {
        Self {
            lang: value.language().into(),
            content: value.content().into(),
        }
    }
}

impl From<&ProvidedAttestation> for wire::LegacyProvidedAttestation {
    fn from(value: &ProvidedAttestation) -> Self {
        Self {
            format: value.format().into(),
            kind: value.kind().into(),
        }
    }
}

impl From<&SupervisoryAuthority> for wire::LegacySupervisoryAuthority {
    fn from(value: &SupervisoryAuthority) -> Self {
        Self {
            country: value.country().into(),
            name: value.name().into(),
            email: value
                .email()
                .iter()
                .map(|value| value.expose().into())
                .collect(),
            form_uri: value
                .form_uri()
                .iter()
                .map(|value| value.expose().into())
                .collect(),
            phone: value
                .phone()
                .iter()
                .map(|value| value.expose().into())
                .collect(),
        }
    }
}

impl From<&PolicyReference> for wire::LegacyPolicyReference {
    fn from(value: &PolicyReference) -> Self {
        Self {
            policy_uri: value.policy_uri().into(),
            kind: value.kind().into(),
        }
    }
}

impl From<&ClaimPath> for wire::LegacyClaimPath {
    fn from(value: &ClaimPath) -> Self {
        Self {
            path: value.path().into(),
        }
    }
}

impl From<&DcSdJwtMetadata> for wire::DcSdJwtMetadata {
    fn from(value: &DcSdJwtMetadata) -> Self {
        Self {
            vct_values: value
                .vct_values()
                .iter()
                .map(|value| value.expose().into())
                .collect(),
        }
    }
}

impl From<&MsoMdocMetadata> for wire::MsoMdocMetadata {
    fn from(value: &MsoMdocMetadata) -> Self {
        Self {
            doctype_value: value.doctype_value().into(),
        }
    }
}

impl From<&CredentialMetadata> for wire::CredentialMetadata {
    fn from(value: &CredentialMetadata) -> Self {
        use wire::__buffa::oneof::credential_metadata::Kind;
        let kind = match value {
            CredentialMetadata::DcSdJwt(value) => {
                Kind::DcSdJwt(Box::new(wire::DcSdJwtMetadata::from(value)))
            }
            CredentialMetadata::MsoMdoc(value) => {
                Kind::MsoMdoc(Box::new(wire::MsoMdocMetadata::from(value)))
            }
        };
        Self::default().with_kind(kind)
    }
}

impl Serialize for WalletRelyingParty {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyWalletRelyingParty::from(self).serialize(serializer)
    }
}
impl Serialize for WalletRelyingPartyService {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyWalletRelyingPartyService::from(self).serialize(serializer)
    }
}
impl Serialize for IntendedUse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyIntendedUse::from(self).serialize(serializer)
    }
}
impl Serialize for CredentialRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyCredentialRequest::from(self).serialize(serializer)
    }
}
impl Serialize for LocalizedText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyLocalizedText::from(self).serialize(serializer)
    }
}
impl Serialize for ProvidedAttestation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyProvidedAttestation::from(self).serialize(serializer)
    }
}
impl Serialize for SupervisoryAuthority {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacySupervisoryAuthority::from(self).serialize(serializer)
    }
}
impl Serialize for PolicyReference {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyPolicyReference::from(self).serialize(serializer)
    }
}
impl Serialize for ClaimPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyClaimPath::from(self).serialize(serializer)
    }
}
impl Serialize for DcSdJwtMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::DcSdJwtMetadata::from(self).serialize(serializer)
    }
}
impl Serialize for MsoMdocMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::MsoMdocMetadata::from(self).serialize(serializer)
    }
}
impl Serialize for CredentialMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::CredentialMetadata::from(self).serialize(serializer)
    }
}
