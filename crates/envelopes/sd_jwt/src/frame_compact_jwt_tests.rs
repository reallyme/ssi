// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_jose::api::contract::JoseJwsTransportCharacterPolicy as Characters;
use reallyme_jose::jws::transport::JwsTransportErrorReason;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;

use super::frame_compact_jwt;
use crate::SdJwtEnvelopeError;

#[test]
fn ascii_and_opaque_admission_remain_distinct() {
    for (input, ascii, opaque) in [
        ("..", true, true),
        ("a..b", true, true),
        ("a.\n.b", true, true),
        ("a.é.b", false, true),
        ("a.b.c.d", false, false),
        ("", false, false),
    ] {
        for (characters, accepted) in [
            (Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_ASCII, ascii),
            (
                Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_OPAQUE_UTF8,
                opaque,
            ),
        ] {
            assert_eq!(
                frame_compact_jwt(input, characters, SdJwtEnvelopeError::InvalidIssuerJwt).is_ok(),
                accepted
            );
        }
    }
}

#[test]
fn malformed_transport_retains_the_owner_reason_and_ssi_context() {
    for (input, reason) in [
        ("", JwsTransportErrorReason::InvalidFraming),
        ("a.b.c.d", JwsTransportErrorReason::InvalidFraming),
        ("a.é.b", JwsTransportErrorReason::InvalidCharacters),
    ] {
        let expected = UpstreamFailure::jose(
            reason.stack_reason(),
            SdJwtEnvelopeError::InvalidIssuerJwt.into(),
        );
        assert_eq!(
            frame_compact_jwt(
                input,
                Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_ASCII,
                SdJwtEnvelopeError::InvalidIssuerJwt,
            )
            .err(),
            Some(SdJwtEnvelopeError::Upstream(expected)),
        );
    }
}

#[test]
#[allow(clippy::expect_used)]
fn framing_borrows_exact_bytes_above_the_shared_verification_budget() {
    let payload = "a".repeat(256 * 1024);
    let compact = format!("header.{payload}.signature");
    let view = frame_compact_jwt(
        &compact,
        Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_ASCII,
        SdJwtEnvelopeError::InvalidIssuerJwt,
    )
    .expect("SSI transport does not impose a verification budget");
    assert_eq!(view.protected_header(), "header");
    assert_eq!(view.payload(), payload);
    assert_eq!(view.signature(), "signature");
    assert_eq!(view.protected_header().as_ptr(), compact.as_ptr());
}
