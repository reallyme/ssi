// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::{base64url::base64url_to_bytes, jcs::canonicalize_json_text};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::SdJwtEnvelopeError;

// A leaf and its ML-DSA-87 Merkle signing certificate exceed 16 KiB after
// base64 encoding into x5c. Bound the decoded JSON and its transport separately.
const MAX_PROTECTED_HEADER_BYTES: usize = 32 * 1024;
const MAX_ENCODED_PROTECTED_HEADER_BYTES: usize = 44 * 1024;
const MAX_X5C_CERTIFICATES: usize = 10;
const MAX_X5C_CERTIFICATE_BYTES: usize = 256 * 1024;

/// Parses the bounded leaf-first `x5c` chain from an SD-JWT issuer JWS.
///
/// This performs only strict structural and size validation. Callers must
/// validate the returned path against deployment-controlled trust anchors and
/// bind the resulting leaf key back to the issuer signature.
pub fn parse_sd_jwt_issuer_x5c(compact: &str) -> Result<Vec<Vec<u8>>, SdJwtEnvelopeError> {
    let issuer_signed_jwt = compact
        .split('~')
        .next()
        .ok_or(SdJwtEnvelopeError::InvalidCompactSerialization)?;
    let parts = crate::frame_compact_jwt::frame_compact_jwt(
        issuer_signed_jwt,
        reallyme_jose::api::contract::JoseJwsTransportCharacterPolicy::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_OPAQUE_UTF8,
        SdJwtEnvelopeError::InvalidIssuerJwt,
    )?;
    let protected = parts.protected_header();
    if protected.len() > MAX_ENCODED_PROTECTED_HEADER_BYTES {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let protected = Zeroizing::new(base64url_to_bytes(protected).map_err(|error| {
        SdJwtEnvelopeError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtEnvelopeError::InvalidIssuerJwt).into(),
        ))
    })?);
    if protected.is_empty() || protected.len() > MAX_PROTECTED_HEADER_BYTES {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let protected =
        core::str::from_utf8(&protected).map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let canonical = Zeroizing::new(
        canonicalize_json_text(protected).map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?,
    );
    let header = crate::sensitive::JsonOwner::parse(canonical.as_bytes())
        .map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let object = header
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
    if object.contains_key("jwk") {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let encoded_chain = object
        .get("x5c")
        .and_then(Value::as_array)
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
    if encoded_chain.is_empty() || encoded_chain.len() > MAX_X5C_CERTIFICATES {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let mut chain = Zeroizing::new(Vec::with_capacity(encoded_chain.len()));
    for encoded in encoded_chain {
        let encoded = encoded
            .as_str()
            .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
        let mut der = Zeroizing::new(reallyme_codec::base64::base64_to_bytes(encoded).map_err(
            |error| {
                SdJwtEnvelopeError::Upstream(identity_core_primitives::map_codec_error::base64(
                    error,
                    (SdJwtEnvelopeError::InvalidIssuerJwt).into(),
                ))
            },
        )?);
        if der.is_empty() || der.len() > MAX_X5C_CERTIFICATE_BYTES {
            return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
        }
        chain.push(core::mem::take(&mut *der));
    }
    Ok(core::mem::take(&mut *chain))
}
