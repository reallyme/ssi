// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_compression_brotli::{brotli_compress, brotli_decompress_with_limit};
use reallyme_did_types::DIDDocument;
use reallyme_ssi_proto_codec::did::{
    decode_sensitive_did_document, encode_proto, json_to_proto, SensitiveDidDocument,
    MAX_DID_PROTO_MESSAGE_BYTES,
};
use zeroize::Zeroizing;

use crate::error::DidApiError;

/// Convert a DID document to protobuf bytes and compress them with Brotli.
pub fn did_to_proto_brotli(doc: &DIDDocument) -> Result<Zeroizing<Vec<u8>>, DidApiError> {
    // This transport boundary preserves the document exactly; semantic
    // normalization and signature processing belong to the DID engine.
    let pb = Zeroizing::new(json_to_proto(doc).map_err(|_| DidApiError::ProtoEncodeFailed)?);
    let bytes = Zeroizing::new(encode_proto(&pb).map_err(|_| DidApiError::ProtoEncodeFailed)?);
    brotli_compress(&bytes).map_err(|_| DidApiError::BrotliEncodeFailed)
}

/// Decompress Brotli protobuf bytes and convert them back to a DID document.
pub fn proto_brotli_to_did(bytes: &[u8]) -> Result<DIDDocument, DidApiError> {
    let decompressed = brotli_decompress_with_limit(bytes, MAX_DID_PROTO_MESSAGE_BYTES)
        .map_err(|_| DidApiError::BrotliDecodeFailed)?;
    decode_sensitive_did_document(&decompressed)
        .map(SensitiveDidDocument::into_document)
        .map_err(|_| DidApiError::ProtoDecodeFailed)
}
