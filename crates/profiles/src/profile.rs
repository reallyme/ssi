// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_profile::LegacyInteroperabilityProfile;

include!("generated/profile_symbols_api.rs");

include!("generated/profile_models_api.rs");

impl From<Profile> for LegacyInteroperabilityProfile {
    fn from(profile: Profile) -> Self {
        let label = match profile {
            Profile::Haip => stringify!(Haip),
            Profile::EudiPid => stringify!(EudiPid),
        };
        Self::default().with_label(label.to_owned())
    }
}

impl TryFrom<&LegacyInteroperabilityProfile> for Profile {
    type Error = ProfileErrorReason;

    fn try_from(wire: &LegacyInteroperabilityProfile) -> Result<Self, Self::Error> {
        match wire.label.as_ref() {
            stringify!(Haip) => Ok(Self::Haip),
            stringify!(EudiPid) => Ok(Self::EudiPid),
            _ => Err(ProfileErrorReason::UnknownProfile),
        }
    }
}

include!("generated/profile_methods_api.rs");

impl Profile {
    const fn display_name_impl(self) -> &'static str {
        match self {
            Self::Haip => HAIP_PROFILE_NAME,
            Self::EudiPid => EUDI_PID_PROFILE_NAME,
        }
    }

    const fn short_name_impl(self) -> &'static str {
        match self {
            Self::Haip => HAIP_SHORT_NAME,
            Self::EudiPid => "EUDI-PID",
        }
    }

    const fn is_eidas_relevant_impl(self) -> bool {
        match self {
            Self::Haip | Self::EudiPid => true,
        }
    }
}
