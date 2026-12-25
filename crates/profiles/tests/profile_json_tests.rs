// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire compatibility for the shared interoperability profile selector.

use reallyme_openid4vc_profiles::{Profile, ProfileErrorReason};
use reallyme_ssi_proto::generated::legacy_profile::LegacyInteroperabilityProfile;

#[test]
fn profiles_keep_the_legacy_json_spellings() -> Result<(), serde_json::Error> {
    for (profile, json, tagged) in [
        (Profile::Haip, r#""Haip""#, r#"{"Haip":null}"#),
        (Profile::EudiPid, r#""EudiPid""#, r#"{"EudiPid":null}"#),
    ] {
        assert_eq!(
            serde_json::to_string(&LegacyInteroperabilityProfile::from(profile))?,
            json
        );
        assert_eq!(
            Profile::try_from(&serde_json::from_str::<LegacyInteroperabilityProfile>(
                json
            )?),
            Ok(profile)
        );
        assert_eq!(
            Profile::try_from(&serde_json::from_str::<LegacyInteroperabilityProfile>(
                tagged
            )?),
            Ok(profile)
        );
    }
    Ok(())
}

#[test]
fn profiles_reject_unknown_and_malformed_selectors() {
    for input in [
        "null",
        "1",
        r#""unknown-profile""#,
        r#"{"Haip":true}"#,
        r#"{"Haip":null,"EudiPid":null}"#,
    ] {
        match serde_json::from_str::<LegacyInteroperabilityProfile>(input) {
            Ok(record) => assert_eq!(
                Profile::try_from(&record),
                Err(ProfileErrorReason::UnknownProfile)
            ),
            Err(error) => assert!(!error.to_string().contains("unknown-profile")),
        }
    }
}
