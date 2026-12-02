// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_registration::{
    LegacyServiceRegistrationLifecycle, ServiceRegistrationStatus as WireStatus,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{ServiceRegistrationLifecycle, ServiceRegistrationStatus};

impl ServiceRegistrationStatus {
    const fn as_wire(self) -> WireStatus {
        match self {
            Self::Active => WireStatus::SERVICE_REGISTRATION_STATUS_ACTIVE,
            Self::Suspended => WireStatus::SERVICE_REGISTRATION_STATUS_SUSPENDED,
            Self::Revoked => WireStatus::SERVICE_REGISTRATION_STATUS_REVOKED,
        }
    }
}

impl Serialize for ServiceRegistrationStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.as_wire().serialize_legacy(serializer)
    }
}

impl<'de> Deserialize<'de> for ServiceRegistrationStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match WireStatus::deserialize_legacy(deserializer)? {
            WireStatus::SERVICE_REGISTRATION_STATUS_ACTIVE => Ok(Self::Active),
            WireStatus::SERVICE_REGISTRATION_STATUS_SUSPENDED => Ok(Self::Suspended),
            WireStatus::SERVICE_REGISTRATION_STATUS_REVOKED => Ok(Self::Revoked),
            WireStatus::SERVICE_REGISTRATION_STATUS_UNSPECIFIED => Err(serde::de::Error::custom(
                crate::RegistrationError::from_reason(crate::RegistrationErrorReason::InvalidField),
            )),
        }
    }
}

impl ServiceRegistrationLifecycle {
    pub(in crate::model) fn to_projection(&self) -> LegacyServiceRegistrationLifecycle {
        LegacyServiceRegistrationLifecycle {
            status: self.status.as_wire().into(),
            created_at: self.created_at.expose().into(),
            suspended_at: self
                .suspended_at
                .as_ref()
                .map(|value| value.expose().into()),
            revoked_at: self.revoked_at.as_ref().map(|value| value.expose().into()),
        }
    }
}

impl Serialize for ServiceRegistrationLifecycle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_projection().serialize(serializer)
    }
}
