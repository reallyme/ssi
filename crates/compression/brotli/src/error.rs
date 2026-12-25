// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<BrotliError> for IdentityCoreErrorReason {
    fn from(error: BrotliError) -> Self {
        match error {
            BrotliError::CompressionFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_BROTLI_COMPRESSION_FAILED
            }
            BrotliError::DecompressionFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_BROTLI_DECOMPRESSION_FAILED
            }
            BrotliError::TrailingData => Self::IDENTITY_CORE_ERROR_REASON_BROTLI_TRAILING_DATA,
            BrotliError::OutputTooLarge => Self::IDENTITY_CORE_ERROR_REASON_BROTLI_OUTPUT_TOO_LARGE,
            BrotliError::WindowTooLarge => Self::IDENTITY_CORE_ERROR_REASON_BROTLI_WINDOW_TOO_LARGE,
        }
    }
}
