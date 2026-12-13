// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::frame_compact_jwt;
use crate::IetfSdJwtVcError;
use envelopes_jwt::jws::transport::JwsTransportErrorReason;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;

fn assert_transport_failure(input: &str, reason: JwsTransportErrorReason) {
    let expected = UpstreamFailure::jose(
        reason.stack_reason(),
        IetfSdJwtVcError::InvalidCompactFormat.into(),
    );
    assert!(matches!(
        frame_compact_jwt(input),
        Err(IetfSdJwtVcError::Upstream(actual)) if actual == expected
    ));
}

#[test]
fn transport_keeps_opaque_members_unauthenticated() {
    for input in [
        "..",
        "a..b",
        "é.payload.signature",
        "a.\t.b",
        "header.payload.signature",
    ] {
        let view = frame_compact_jwt(input);
        assert!(view.is_ok(), "opaque framing preserves existing admission");
    }
    for input in ["", ".", "a.b.c.d"] {
        assert_transport_failure(input, JwsTransportErrorReason::InvalidFraming);
    }
}

#[test]
fn transport_uses_the_ssi_budget_without_a_verification_clamp() {
    let mut input = "a".repeat(crate::sensitive::MAX_COMPACT_SD_JWT_BYTES - 2);
    input.push_str("..");
    assert!(frame_compact_jwt(&input).is_ok());
    input.push('b');
    assert_transport_failure(&input, JwsTransportErrorReason::InputTooLarge);
}
