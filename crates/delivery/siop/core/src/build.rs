// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{SiopAuthenticationRequest, SiopDeliveryError};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/build_symbols_api.rs");

include!("generated/build_result_api.rs");

impl core::fmt::Debug for BuildSiopAuthenticationRequestInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("BuildSiopAuthenticationRequestInput")
            .field("contents", &"<redacted>")
            .finish()
    }
}

include!("generated/build_operations_api.rs");

fn build_siop_authentication_request_impl(
    mut input: BuildSiopAuthenticationRequestInput,
) -> Result<SiopAuthenticationRequest, SiopDeliveryError> {
    validate_request_fields(
        input.client_id.as_str(),
        input.nonce.as_slice(),
        input.state.as_str(),
        input.response_mode.as_str(),
        input.scope.as_slice(),
    )?;
    if input.ttl_secs == 0 || input.ttl_secs > MAX_SIOP_REQUEST_LIFETIME_SECONDS {
        return Err(SiopDeliveryError::InvalidInput);
    }

    let expires_at = input
        .now_unix
        .checked_add(input.ttl_secs)
        .ok_or(SiopDeliveryError::InvalidInput)?;

    Ok(SiopAuthenticationRequest {
        client_id: core::mem::take(&mut input.client_id),
        nonce: core::mem::take(&mut input.nonce),
        state: core::mem::take(&mut input.state),
        response_mode: core::mem::take(&mut input.response_mode),
        scope: core::mem::take(&mut input.scope),
        created_at: input.now_unix,
        expires_at,
    })
}

fn validate_siop_authentication_request_impl(
    req: &SiopAuthenticationRequest,
    now_unix: u64,
) -> Result<(), SiopDeliveryError> {
    validate_request_fields(
        req.client_id.as_str(),
        req.nonce.as_slice(),
        req.state.as_str(),
        req.response_mode.as_str(),
        req.scope.as_slice(),
    )?;

    let lifetime = req
        .expires_at
        .checked_sub(req.created_at)
        .ok_or(SiopDeliveryError::InvalidInput)?;
    if lifetime == 0 || lifetime > MAX_SIOP_REQUEST_LIFETIME_SECONDS {
        return Err(SiopDeliveryError::InvalidInput);
    }
    if now_unix > req.expires_at {
        return Err(SiopDeliveryError::Expired);
    }
    if req.created_at > now_unix {
        return Err(SiopDeliveryError::InvalidInput);
    }

    Ok(())
}

fn validate_request_fields(
    client_id: &str,
    nonce: &[u8],
    state: &str,
    response_mode: &str,
    scopes: &[String],
) -> Result<(), SiopDeliveryError> {
    if client_id.is_empty()
        || client_id.len() > MAX_SIOP_TEXT_BYTES
        || response_mode.is_empty()
        || response_mode.len() > MAX_SIOP_TEXT_BYTES
        || nonce.len() != SIOP_NONCE_BYTES
        || state.len() < MIN_SIOP_STATE_BYTES
        || state.len() > MAX_SIOP_TEXT_BYTES
        || scopes.is_empty()
        || scopes.len() > MAX_SIOP_SCOPES
    {
        return Err(SiopDeliveryError::InvalidInput);
    }

    for (index, scope) in scopes.iter().enumerate() {
        if scope.is_empty() || scope.len() > MAX_SIOP_SCOPE_BYTES {
            return Err(SiopDeliveryError::InvalidInput);
        }
        let preceding = scopes.get(..index).ok_or(SiopDeliveryError::InvalidInput)?;
        if preceding.iter().any(|existing| existing == scope) {
            return Err(SiopDeliveryError::InvalidInput);
        }
    }

    Ok(())
}
