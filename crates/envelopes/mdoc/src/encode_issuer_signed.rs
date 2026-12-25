// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical ISO IssuerSigned encoding for issuance transports.

use crate::cbor::encode_issuer_signed_cbor;
use crate::{MdocEnvelopeError, MdocIssuerSignedDocument};

include!("generated/encode_issuer_signed_operations_api.rs");

fn encode_mdoc_issuer_signed_cbor_impl(
    document: &MdocIssuerSignedDocument,
) -> Result<Vec<u8>, MdocEnvelopeError> {
    encode_issuer_signed_cbor(&document.issuer_signed)
}
