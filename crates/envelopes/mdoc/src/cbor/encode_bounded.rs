// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use reallyme_codec::cbor::general::{encode_value, CborError, ErrorReason, Limits, Profile};
use zeroize::Zeroizing;

use super::project_encoding::project;
use crate::MdocEnvelopeError;

#[cfg(test)]
#[path = "encoding_compatibility_tests.rs"]
mod encoding_compatibility_tests;

pub(super) fn encode_bounded(value: &Value) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    encode_bounded_with_limit(
        value,
        crate::MAX_MDOC_CBOR_INPUT_BYTES,
        MdocEnvelopeError::Cbor,
    )
}

pub(super) fn encode_bounded_with_limit(
    value: &Value,
    maximum: usize,
    limit_error: MdocEnvelopeError,
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    let projected = project(value, maximum, limit_error)?;
    let limits = Limits::default()
        .with_output_bytes(maximum)
        .and_then(|limits| limits.with_entries(reallyme_codec::cbor::general::MAX_ENTRIES))
        .map_err(|error| codec_error(error, MdocEnvelopeError::Cbor))?;
    // The projection has already selected the legacy float encodings. Received
    // serialization retains them and ordered maps. Codec measures before
    // allocating and wipes partial output on every failure.
    let encoded = encode_value(&projected, Profile::received(), limits).map_err(|error| {
        let context = if error.reason() == ErrorReason::OutputLimit {
            limit_error
        } else {
            MdocEnvelopeError::Cbor
        };
        codec_error(error, context)
    })?;
    Ok(Zeroizing::new(encoded.as_bytes().to_vec()))
}

pub(super) fn codec_error(error: CborError, context: MdocEnvelopeError) -> MdocEnvelopeError {
    MdocEnvelopeError::Upstream(
        reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
            error.reason(),
            context.into(),
        ),
    )
}
