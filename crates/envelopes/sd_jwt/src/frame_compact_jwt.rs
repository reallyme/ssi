// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_jose::api::contract::{
    JoseJwsTransportCharacterPolicy, JoseJwsTransportFrameBudgets, JoseJwsTransportMemberPolicy,
    JoseJwsTransportPolicy,
};
use reallyme_jose::jws::transport::{
    frame_compact_jws_unauthenticated, FrameCompactJwsRequest, UnauthenticatedCompactJwsView,
};

use crate::SdJwtEnvelopeError;

const MIN_TRANSPORT_INPUT_BUDGET_BYTES: u64 = 1;

/// Projects this profile's admission policy into the shared framing contract.
/// Opaque transport is deliberately separate from signature verification:
/// parsing an SD-JWT must not claim to authenticate or normalize its JWTs.
pub(crate) fn frame_compact_jwt(
    input: &str,
    characters: JoseJwsTransportCharacterPolicy,
    context: SdJwtEnvelopeError,
) -> Result<UnauthenticatedCompactJwsView<'_>, SdJwtEnvelopeError> {
    // The enclosing SD-JWT entrypoint owns aggregate resource limits. Using
    // its already-borrowed input length preserves the existing profile bounds
    // without imposing the shared verifier's smaller, unrelated limit.
    // Zero denotes a missing contract budget. Even an empty, malformed token
    // must receive an explicit budget so its reason remains invalid framing.
    let limit = u64::try_from(input.len())
        .map_err(|_| context)?
        .max(MIN_TRANSPORT_INPUT_BUDGET_BYTES);
    let member = || {
        JoseJwsTransportMemberPolicy::default()
            .with_characters(characters)
            .with_allow_empty(true)
    };
    let policy = JoseJwsTransportPolicy::default()
        .with_protected_header(member())
        .with_payload(member())
        .with_signature(member());
    let budgets = JoseJwsTransportFrameBudgets::default().with_max_input_bytes(limit);
    frame_compact_jws_unauthenticated(&FrameCompactJwsRequest {
        compact: input,
        policy: &policy,
        budgets: &budgets,
    })
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            context.into(),
        ))
    })
}

#[cfg(test)]
#[path = "frame_compact_jwt_tests.rs"]
mod tests;
