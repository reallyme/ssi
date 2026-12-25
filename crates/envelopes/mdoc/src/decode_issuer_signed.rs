// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical ISO IssuerSigned decoding for issuance transports.

use crate::cbor::decode_issuer_signed_cbor;
use crate::{MdocEnvelopeError, MdocInvalidInputReason, MdocIssuerSignedDocument};

const MAX_DOC_TYPE_BYTES: usize = 256;

include!("generated/decode_issuer_signed_operations_api.rs");

fn decode_mdoc_issuer_signed_cbor_impl(
    bytes: &[u8],
    expected_doc_type: &str,
) -> Result<MdocIssuerSignedDocument, MdocEnvelopeError> {
    if expected_doc_type.trim().is_empty() || expected_doc_type.len() > MAX_DOC_TYPE_BYTES {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::EmptyDocType,
        ));
    }
    let issuer_signed = decode_issuer_signed_cbor(bytes)?;
    Ok(MdocIssuerSignedDocument {
        doc_type: expected_doc_type.to_owned(),
        issuer_signed,
    })
}
