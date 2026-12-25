// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encode the generated JSON graph without retiring unwiped output buffers.

use buffa::json::GuardedJsonMessage;
use reallyme_ssi_proto::GuardedBytes;
use zeroize::Zeroizing;

use crate::validate_json::JsonBoundaryError;

include!("generated/encode_json_providers_api.rs");

fn encode_guarded_json_impl<T: GuardedJsonMessage>(
    value: &T,
) -> Result<GuardedBytes, JsonBoundaryError> {
    // The original entry point accepts inputs whose owner already bounds
    // their size. A Vec cannot represent more than isize::MAX bytes.
    let capacity =
        usize::try_from(isize::MAX).map_err(|_| JsonBoundaryError::invalid_document())?;
    encode_guarded_json_with_limit(value, capacity)
}

fn encode_guarded_json_text_impl<T: GuardedJsonMessage>(
    value: &T,
    max_bytes: usize,
) -> Result<Zeroizing<String>, JsonBoundaryError> {
    value
        .guarded_json_text(max_bytes)
        .map_err(|_| JsonBoundaryError::invalid_document())
}

fn encode_guarded_json_with_limit_impl<T: GuardedJsonMessage>(
    value: &T,
    max_bytes: usize,
) -> Result<GuardedBytes, JsonBoundaryError> {
    let mut bytes = value
        .guarded_json_bytes(max_bytes)
        .map_err(|_| JsonBoundaryError::invalid_document())?;
    Ok(core::mem::take(&mut *bytes).into())
}
