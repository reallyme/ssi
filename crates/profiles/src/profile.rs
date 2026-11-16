// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_profile::LegacyInteroperabilityProfile;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Canonical HAIP profile name.
pub const HAIP_PROFILE_NAME: &str = "OpenID4VC High Assurance Interoperability Profile";

/// Stable HAIP short name used in documentation and diagnostics.
pub const HAIP_SHORT_NAME: &str = "HAIP";

/// HAIP profile version implemented across the workspace.
pub const HAIP_VERSION: &str = "1.0";

/// EUDI PID profile name.
pub const EUDI_PID_PROFILE_NAME: &str = "EUDI PID Profile";

/// A well-known interoperability profile shared across protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Profile {
    /// HAIP: OpenID4VC High Assurance Interoperability Profile.
    Haip,
    /// EUDI Personal Identification Data profile.
    EudiPid,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid interoperability profile")]
struct InvalidInteropProfile;

impl Serialize for Profile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let label = match self {
            Self::Haip => stringify!(Haip),
            Self::EudiPid => stringify!(EudiPid),
        };
        LegacyInteroperabilityProfile::default()
            .with_label(label.to_owned())
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyInteroperabilityProfile::deserialize(deserializer)?;
        match wire.label.as_ref() {
            stringify!(Haip) => Ok(Self::Haip),
            stringify!(EudiPid) => Ok(Self::EudiPid),
            _ => Err(de::Error::custom(InvalidInteropProfile)),
        }
    }
}

impl Profile {
    /// Returns the canonical, human-readable profile name.
    ///
    /// # Examples
    ///
    /// ```
    /// use reallyme_openid4vc_profiles::{Profile, HAIP_PROFILE_NAME};
    ///
    /// assert_eq!(Profile::Haip.display_name(), HAIP_PROFILE_NAME);
    /// ```
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Haip => HAIP_PROFILE_NAME,
            Self::EudiPid => EUDI_PID_PROFILE_NAME,
        }
    }

    /// Returns the stable short name.
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Haip => HAIP_SHORT_NAME,
            Self::EudiPid => "EUDI-PID",
        }
    }

    /// Returns true when the profile is part of the eIDAS high-assurance path.
    #[must_use]
    pub const fn is_eidas_relevant(self) -> bool {
        match self {
            Self::Haip | Self::EudiPid => true,
        }
    }
}
