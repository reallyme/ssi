// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SSI protobuf error mapping for protocol-independent compression failures.

use reallyme_compression_brotli::BrotliError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/compression_operations_api.rs");

const fn brotli_error_to_proto_reason_impl(error: BrotliError) -> IdentityCoreErrorReason {
    match error {
        BrotliError::CompressionFailed => {
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED
        }
        BrotliError::DecompressionFailed
        | BrotliError::TrailingData
        | BrotliError::WindowTooLarge => {
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
        }
        BrotliError::OutputTooLarge => {
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
        }
        _ => IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
    }
}

#[cfg(test)]
#[path = "compression_tests.rs"]
mod tests;
