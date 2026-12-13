// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_jwt::api::contract::{
    JoseJwsTransportCharacterPolicy as Characters, JoseJwsTransportFrameBudgets,
    JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
};
use envelopes_jwt::jws::transport::{
    frame_compact_jws_unauthenticated, FrameCompactJwsRequest, UnauthenticatedCompactJwsView,
};

use crate::IetfSdJwtVcError;

/// Preserve opaque compact transport until the selected JOSE verifier runs.
pub(crate) fn frame_compact_jwt(
    input: &str,
) -> Result<UnauthenticatedCompactJwsView<'_>, IetfSdJwtVcError> {
    let context = reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(IetfSdJwtVcError::InvalidCompactFormat);
    let limit = u64::try_from(crate::sensitive::MAX_COMPACT_SD_JWT_BYTES)
        .map_err(|_| IetfSdJwtVcError::InvalidCompactFormat)?;
    let member = || {
        JoseJwsTransportMemberPolicy::default()
            .with_characters(Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_OPAQUE_UTF8)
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
        IetfSdJwtVcError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            context,
        ))
    })
}

#[cfg(test)]
#[path = "frame_compact_jwt_tests.rs"]
mod tests;
