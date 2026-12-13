// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;

use super::{ClientInstanceStatus, CompactJwt};
use crate::{OauthError, OauthResult, Reason};

fn fixture(payload: &str) -> OauthResult<CompactJwt> {
    CompactJwt::new(
        [
            bytes_to_base64url(br#"{"alg":"ES256"}"#),
            bytes_to_base64url(payload.as_bytes()),
            bytes_to_base64url(&[0_u8; 64]),
        ]
        .join("."),
    )
}

#[test]
fn preserves_signed_status_separately_from_jwt_expiry() -> OauthResult<()> {
    let jwt = fixture(
        r#"{"exp":5,"client_status":{"exp":40,"status":{"status_list":{"uri":"https://status.example/list","idx":7}}}}"#,
    )?;
    let status = ClientInstanceStatus::parse(&jwt)?
        .ok_or_else(|| OauthError::new(Reason::InvalidClientAttestation))?;
    assert_eq!(status.expires_at(), 40);
    assert_eq!(status.index(), 7);
    assert_eq!(status.uri(), "https://status.example/list");
    Ok(())
}

#[test]
fn rejects_null_negative_indexes_and_local_urls() -> OauthResult<()> {
    for payload in [
        r#"{"client_status":null}"#,
        r#"{"client_status":{"exp":40,"status":{"status_list":{"uri":"https://status.example/list","idx":-1}}}}"#,
        r#"{"client_status":{"exp":40,"status":{"status_list":{"uri":"https://127.0.0.1/list","idx":1}}}}"#,
    ] {
        let jwt = fixture(payload)?;
        assert_eq!(
            ClientInstanceStatus::parse(&jwt)
                .err()
                .map(|error| error.reason()),
            Some(Reason::InvalidClientAttestation)
        );
    }
    Ok(())
}
