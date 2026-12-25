// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::Zeroize;

use crate::{RegistrationError, RegistrationErrorReason};

include!("generated/protocol_models_api.rs");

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

impl From<ProtocolProfile> for reallyme_ssi_proto::generated::legacy_registration::ProtocolProfile {
    fn from(profile: ProtocolProfile) -> Self {
        match profile {
            ProtocolProfile::Ts5V1_5 => Self::PROTOCOL_PROFILE_TS5_V1_5,
            ProtocolProfile::Ts5V1_6 => Self::PROTOCOL_PROFILE_TS5_V1_6,
            ProtocolProfile::EuReferenceLegacyV0_2_2 => {
                Self::PROTOCOL_PROFILE_EU_REFERENCE_LEGACY_V0_2_2
            }
        }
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
