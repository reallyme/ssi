// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire compatibility for the shared interoperability profile selector.

use reallyme_openid4vc_profiles::Profile;

#[test]
fn profiles_keep_the_legacy_json_spellings() -> Result<(), serde_json::Error> {
    for (profile, json, tagged) in [
        (Profile::Haip, r#""Haip""#, r#"{"Haip":null}"#),
        (Profile::EudiPid, r#""EudiPid""#, r#"{"EudiPid":null}"#),
    ] {
        assert_eq!(serde_json::to_string(&profile)?, json);
        assert_eq!(serde_json::from_str::<Profile>(json)?, profile);
        assert_eq!(serde_json::from_str::<Profile>(tagged)?, profile);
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
        assert!(matches!(
            serde_json::from_str::<Profile>(input),
            Err(error) if !error.to_string().contains("unknown-profile")
        ));
    }
}
