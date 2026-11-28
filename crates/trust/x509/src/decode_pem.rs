// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retain Codec's guarded ownership and authoritative PEM failure classification.

use reallyme_codec::operation_contract::process_operation_response;
use reallyme_codec_proto::{
    decode_protobuf, encode_protobuf,
    generated::proto::reallyme::codec::v1::{
        codec_api_error::Error, codec_api_operation_request::Operation,
        codec_api_operation_response::Outcome, codec_api_operation_result::Result as Output,
        CodecApiError, CodecApiOperationRequest, CodecApiOperationResponse,
        CodecPemBundleDecodeOptions, CodecPemBundleDecodeRequest, CodecPemBundleDecodeResult,
        CodecPemDecodeScope, CodecPemSyntaxProfile,
    },
};
use reallyme_ssi_proto::{
    generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason,
    upstream_failure::{CodecErrorReason, UpstreamFailure},
};

use crate::X509Error;

pub(crate) fn decode_pem(
    input: &[u8],
    input_limit: usize,
    scope: CodecPemDecodeScope,
) -> Result<CodecPemBundleDecodeResult, X509Error> {
    let limit = u32::try_from(input_limit).map_err(|_| internal_failure())?;
    // Only CERTIFICATE blocks count against the chain/DER limits, after label
    // selection. An input-sized body/block budget cannot reject an otherwise
    // accepted bundle containing large or numerous ignored legacy blocks.
    let options = CodecPemBundleDecodeOptions::default()
        .with_syntax_profile(CodecPemSyntaxProfile::CODEC_PEM_SYNTAX_PROFILE_COMPATIBLE)
        .with_scope(scope)
        .with_max_input_len(limit)
        .with_max_der_len(limit)
        .with_max_blocks(limit);
    let request =
        CodecApiOperationRequest::default().with_operation(Operation::PemBundleDecode(Box::new(
            CodecPemBundleDecodeRequest::default()
                .with_pem(input.to_vec())
                .with_options(options),
        )));
    // The native PemError has no global reason adapter in Codec 0.4.6. Its
    // generated operation dispatch owns that classification. Use it directly
    // rather than duplicating the owner's mapping or parsing a failure twice.
    // Generated payload owners and both transport buffers wipe on every exit.
    let encoded = encode_protobuf(&request).map_err(|error| failure(error.reason()))?;
    let bytes = process_operation_response(&encoded);
    let mut response: CodecApiOperationResponse =
        decode_protobuf(&bytes).map_err(|error| failure(error.reason()))?;
    match response.outcome.as_mut() {
        Some(Outcome::Result(result)) => match result.result.as_mut() {
            Some(Output::PemBundleDecode(blocks)) => Ok(core::mem::take(blocks.as_mut())),
            _ => Err(internal_failure()),
        },
        Some(Outcome::Error(error)) => Err(owner_failure(error)),
        None => Err(internal_failure()),
    }
}

fn owner_failure(error: &CodecApiError) -> X509Error {
    // Forward the generated reason in every owner branch, including transport
    // and backend failures; SSI contributes only the legacy X.509 context.
    let reason = match error.error.as_ref() {
        Some(Error::BaseEncoding(value)) => value.reason,
        Some(Error::Pem(value)) => value.reason,
        Some(Error::Multiformat(value)) => value.reason,
        Some(Error::Canonicalization(value)) => value.reason,
        Some(Error::Backend(value)) => value.reason,
        Some(Error::Boundary(value)) => value.reason,
        Some(Error::GeneralCbor(value)) => value.reason,
        Some(Error::Der(value)) => value.reason,
        Some(Error::Tlv(value)) => value.reason,
        None => return internal_failure(),
    };
    match reason.as_known() {
        Some(CodecErrorReason::CODEC_ERROR_REASON_UNSPECIFIED) | None => internal_failure(),
        Some(reason) => failure(reason),
    }
}

fn internal_failure() -> X509Error {
    failure(CodecErrorReason::CODEC_ERROR_REASON_BACKEND_INTERNAL)
}

fn failure(reason: CodecErrorReason) -> X509Error {
    X509Error::Upstream(UpstreamFailure::codec(
        reason,
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_INVALID_PEM,
    ))
}
