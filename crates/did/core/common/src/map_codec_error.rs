// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Normalize legacy scalar errors once, using Codec's public reason contract.

use reallyme_codec::{base64::Base64Error, base64url::Base64UrlError};
use reallyme_ssi_proto::{
    generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason,
    upstream_failure::{CodecErrorReason, UpstreamFailure},
};

/// Retain Codec ownership when a legacy Base64 API returns a native error.
#[must_use]
pub fn base64(error: Base64Error, context: IdentityCoreErrorReason) -> UpstreamFailure {
    UpstreamFailure::codec(error.reason(), context)
}

/// Retain Codec ownership when a legacy Base64URL API returns a native error.
#[must_use]
pub fn base64url(error: Base64UrlError, context: IdentityCoreErrorReason) -> UpstreamFailure {
    let reason = match error {
        Base64UrlError::Invalid => CodecErrorReason::CODEC_ERROR_REASON_BASE_INVALID_BASE64URL,
        Base64UrlError::InputTooLarge => CodecErrorReason::CODEC_ERROR_REASON_BASE_INPUT_TOO_LARGE,
        _ => CodecErrorReason::CODEC_ERROR_REASON_BACKEND_INTERNAL,
    };
    UpstreamFailure::codec(reason, context)
}
