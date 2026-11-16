// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_ssi_proto::generated::proto::identity::presentation::legacy::v1::LegacyMerkleBinding;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::SdJwtVpError;

pub(crate) fn encode_disclosure_set_hash(hash: &[u8]) -> Result<Map<String, Value>, SdJwtVpError> {
    let extension =
        LegacyMerkleBinding::default().with_disclosure_set_hash(bytes_to_base64url(hash));
    match serde_json::to_value(&extension).map_err(|_| SdJwtVpError::Serialization)? {
        Value::Object(claims) => Ok(claims),
        _ => Err(SdJwtVpError::Serialization),
    }
}

pub(crate) fn decode_disclosure_set_hash(payload: &Value) -> Result<Vec<u8>, SdJwtVpError> {
    let extension = LegacyMerkleBinding::deserialize(payload)
        .map_err(|_| SdJwtVpError::DisclosureSetMismatch)?;
    let encoded = extension
        .disclosure_set_hash
        .as_ref()
        .ok_or(SdJwtVpError::DisclosureSetMismatch)?;
    base64url_to_bytes(encoded.as_ref()).map_err(|_| SdJwtVpError::DisclosureSetMismatch)
}
