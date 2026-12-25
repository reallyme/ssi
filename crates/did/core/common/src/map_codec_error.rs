// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Normalize legacy scalar errors once, using Codec's public reason contract.

use reallyme_codec::{base64::Base64Error, base64url::Base64UrlError};
use reallyme_ssi_proto::{
    generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason,
    upstream_failure::{CodecErrorReason, UpstreamFailure},
};

include!("generated/map_codec_error_operations_api.rs");

fn base64_impl(error: Base64Error, context: IdentityCoreErrorReason) -> UpstreamFailure {
    UpstreamFailure::codec(error.reason(), context)
}

fn base64url_impl(error: Base64UrlError, context: IdentityCoreErrorReason) -> UpstreamFailure {
    let reason = match error {
        Base64UrlError::Invalid => CodecErrorReason::CODEC_ERROR_REASON_BASE_INVALID_BASE64URL,
        Base64UrlError::InputTooLarge => CodecErrorReason::CODEC_ERROR_REASON_BASE_INPUT_TOO_LARGE,
        _ => CodecErrorReason::CODEC_ERROR_REASON_BACKEND_INTERNAL,
    };
    UpstreamFailure::codec(reason, context)
}
