// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

/// Typed Brotli wrapper failures.
///
/// Variants avoid embedding backend error text or raw input data because
/// compressed identity payloads can be attacker-controlled.
#[derive(Debug, Clone, Copy, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum BrotliError {
    /// Compression failed in the Brotli backend.
    #[error("brotli compression failed")]
    CompressionFailed,

    /// Decompression failed before producing a trusted payload.
    #[error("brotli decompression failed")]
    DecompressionFailed,

    /// Authenticated framing requires one canonical Brotli stream and no suffix.
    #[error("brotli stream contains trailing data")]
    TrailingData,

    /// Decompressed output exceeded the configured maximum length.
    #[error("brotli decompressed output exceeds configured limit")]
    OutputTooLarge,

    /// The stream requests a decoder window outside the strict RFC bound.
    #[error("brotli decoder window exceeds the RFC limit")]
    WindowTooLarge,
}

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
