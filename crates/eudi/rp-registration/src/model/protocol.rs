// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::Zeroize;

use crate::{RegistrationError, RegistrationErrorReason};

/// Closed ETSI TS 119 475 Annex A.2 WRP entitlement registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Zeroize)]
#[non_exhaustive]
pub enum WrpEntitlement {
    /// General service provider.
    ServiceProvider,
    /// Qualified EAA provider.
    QualifiedEaaProvider,
    /// Non-qualified EAA provider.
    NonQualifiedEaaProvider,
    /// Public-sector EAA provider.
    PublicSectorEaaProvider,
    /// Person-identification-data provider.
    PidProvider,
    /// Qualified electronic-seal certificate provider.
    QualifiedEsealCertificateProvider,
    /// Qualified electronic-signature certificate provider.
    QualifiedEsignatureCertificateProvider,
    /// Remote qualified electronic-seal creation-device provider.
    RemoteQualifiedEsealDeviceProvider,
    /// Remote qualified electronic-signature creation-device provider.
    RemoteQualifiedEsignatureDeviceProvider,
    /// Non-qualified remote electronic-signature or seal creation provider.
    EsignatureEsealCreationProvider,
}

impl WrpEntitlement {
    pub(crate) fn parse(value: &str) -> Result<Self, RegistrationError> {
        match value {
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_SERVICE_PROVIDER_JSON_NAME => Ok(Self::ServiceProvider),
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_QUALIFIED_EAA_PROVIDER_JSON_NAME => {
                Ok(Self::QualifiedEaaProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_NON_QUALIFIED_EAA_PROVIDER_JSON_NAME => {
                Ok(Self::NonQualifiedEaaProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_PUBLIC_SECTOR_EAA_PROVIDER_JSON_NAME => {
                Ok(Self::PublicSectorEaaProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_PID_PROVIDER_JSON_NAME => Ok(Self::PidProvider),
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_QUALIFIED_ESEAL_CERTIFICATE_PROVIDER_JSON_NAME => {
                Ok(Self::QualifiedEsealCertificateProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_QUALIFIED_ESIGNATURE_CERTIFICATE_PROVIDER_JSON_NAME => {
                Ok(Self::QualifiedEsignatureCertificateProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESEAL_DEVICE_PROVIDER_JSON_NAME => {
                Ok(Self::RemoteQualifiedEsealDeviceProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESIGNATURE_DEVICE_PROVIDER_JSON_NAME => {
                Ok(Self::RemoteQualifiedEsignatureDeviceProvider)
            }
            reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_ESIGNATURE_ESEAL_CREATION_PROVIDER_JSON_NAME => {
                Ok(Self::EsignatureEsealCreationProvider)
            }
            _ => Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            )),
        }
    }

    pub(crate) const fn provides_wallet_attestations(self) -> bool {
        matches!(
            self,
            Self::QualifiedEaaProvider
                | Self::NonQualifiedEaaProvider
                | Self::PublicSectorEaaProvider
                | Self::PidProvider
        )
    }
}

/// Pinned registration protocol profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Zeroize)]
#[non_exhaustive]
pub enum ProtocolProfile {
    /// EUDI TS5 registrar API v1.5.
    Ts5V1_5,
    /// EUDI TS5 registrar API v1.6.
    Ts5V1_6,
    /// Explicit compatibility profile for the pinned v0.2.2 reference service.
    EuReferenceLegacyV0_2_2,
}

/// Caller-selected authenticated payload shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Zeroize)]
#[non_exhaustive]
pub enum RegistryPayloadShape {
    /// Current `SignedWRPArray` response.
    Ts5SignedWrpArray,
    /// Current `SignedWRP` response.
    Ts5SignedWrp,
    /// Current signed intended-use-check response.
    Ts5SignedIntendedUseCheck,
    /// Explicit legacy raw WRP array.
    LegacyRawWrpArray,
    /// Explicit legacy raw WRP object.
    LegacyRawWrp,
    /// Explicit legacy raw Boolean.
    ///
    /// The legacy Boolean has no authenticated issuer, issue time, or query
    /// binding. Authentication parses it strictly and then always fails closed
    /// with [`crate::RegistrationErrorReason::UnboundLegacyAnswer`].
    LegacyRawBoolean,
}

// Keep the semantic enum independent of the schema's legacy wire spelling.
impl serde::Serialize for ProtocolProfile {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = match self {
            Self::Ts5V1_5 => reallyme_ssi_proto::generated::legacy_registration::ProtocolProfile::PROTOCOL_PROFILE_TS5_V1_5,
            Self::Ts5V1_6 => reallyme_ssi_proto::generated::legacy_registration::ProtocolProfile::PROTOCOL_PROFILE_TS5_V1_6,
            Self::EuReferenceLegacyV0_2_2 => reallyme_ssi_proto::generated::legacy_registration::ProtocolProfile::PROTOCOL_PROFILE_EU_REFERENCE_LEGACY_V0_2_2,
        };
        value.serialize_legacy(serializer)
    }
}

impl WrpEntitlement {
    pub(in crate::model) const fn to_projection(
        self,
    ) -> reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement {
        match self {
            Self::ServiceProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_SERVICE_PROVIDER,
            Self::QualifiedEaaProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_QUALIFIED_EAA_PROVIDER,
            Self::NonQualifiedEaaProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_NON_QUALIFIED_EAA_PROVIDER,
            Self::PublicSectorEaaProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_PUBLIC_SECTOR_EAA_PROVIDER,
            Self::PidProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_PID_PROVIDER,
            Self::QualifiedEsealCertificateProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_QUALIFIED_ESEAL_CERTIFICATE_PROVIDER,
            Self::QualifiedEsignatureCertificateProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_QUALIFIED_ESIGNATURE_CERTIFICATE_PROVIDER,
            Self::RemoteQualifiedEsealDeviceProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESEAL_DEVICE_PROVIDER,
            Self::RemoteQualifiedEsignatureDeviceProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESIGNATURE_DEVICE_PROVIDER,
            Self::EsignatureEsealCreationProvider => reallyme_ssi_proto::generated::legacy_registration::WrpEntitlement::WRP_ENTITLEMENT_ESIGNATURE_ESEAL_CREATION_PROVIDER,
        }
    }
}

impl serde::Serialize for WrpEntitlement {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_projection().serialize_legacy(serializer)
    }
}
