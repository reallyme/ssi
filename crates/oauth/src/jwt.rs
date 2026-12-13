// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compact JWT helpers with injected signing and verification.

use core::fmt;
use std::io::{Cursor, ErrorKind};

use reallyme_jose::api::contract::{
    JoseErrorReason, JoseInspectedCompactJws, JoseJwsInspectRequest,
    JoseJwsSignWithProviderRequest, JoseJwsVerifyWithProviderRequest,
};
use reallyme_jose::jws::{
    compact_jws_signing_parts, external_jws_algorithm, inspect_compact_jws,
    sign_compact_jws_with_provider, verify_compact_jws_with_provider,
};
use reallyme_jose::wire::JoseWireError;
use serde::de::DeserializeOwned;
use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{OauthError, OauthResult, Reason};
use crate::strict_json::validate_strict_json;
use crate::validation::{validate_compact_jwt, MAX_COMPACT_JWT_BYTES};

/// Compact JWT value.
pub struct CompactJwt {
    input: JoseJwsInspectRequest,
}

impl PartialEq for CompactJwt {
    fn eq(&self, other: &Self) -> bool {
        self.input.compact == other.input.compact
    }
}

impl Eq for CompactJwt {}

impl fmt::Debug for CompactJwt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompactJwt([REDACTED])")
    }
}

impl Zeroize for CompactJwt {
    fn zeroize(&mut self) {
        self.input.compact.zeroize();
    }
}

impl Drop for CompactJwt {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CompactJwt {}

impl CompactJwt {
    /// Creates a compact JWT after shape validation.
    pub fn new(value: String) -> OauthResult<Self> {
        Self::from_input(JoseJwsInspectRequest::default().with_compact(value))
    }

    fn from_input(mut input: JoseJwsInspectRequest) -> OauthResult<Self> {
        validate_compact_jwt(&input.compact)?;
        input.max_compact_bytes = Some(compact_limit()?);
        Ok(Self { input })
    }

    /// Returns the JWT string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.input.compact.as_str()
    }

    /// Splits the compact JWT into signing input and signature.
    pub fn signing_parts(&self) -> OauthResult<(&str, &str)> {
        let [signing_input, signature] = compact_jws_signing_parts(self.as_str())?;
        Ok((signing_input, signature))
    }
}

/// Asymmetric JWT signer injected by holder or adapter code.
pub trait JwtSigner {
    /// JOSE `alg` value used by the signer.
    fn algorithm(&self) -> &str;

    /// Signs the compact JWT signing input.
    fn sign(&self, signing_input: &[u8]) -> OauthResult<Vec<u8>>;
}

/// Compact JWT verifier injected by issuer or adapter code.
pub trait JwtVerifier {
    /// Verifies the compact JWT signature against the supplied protected header.
    fn verify(
        &self,
        protected_header: &serde_json::Value,
        signing_input: &[u8],
        signature: &[u8],
    ) -> OauthResult<()>;
}

/// Builds a compact JWS from a typed header and payload.
pub fn sign_compact_jwt<H, P>(
    header: &H,
    payload: &P,
    signer: &dyn JwtSigner,
) -> OauthResult<CompactJwt>
where
    H: Serialize,
    P: Serialize,
{
    let mut header_json = encode_json(header)?;
    let mut payload_json = encode_json(payload)?;
    let request = JoseJwsSignWithProviderRequest::default()
        .with_protected_header_json(core::mem::take(&mut *header_json))
        .with_payload(core::mem::take(&mut *payload_json))
        .with_algorithm(external_jws_algorithm(signer.algorithm())?)
        .with_max_compact_bytes(compact_limit()?)
        // DPoP carries its public proof JWK. The signer already owns the key.
        .with_allow_embedded_jwk(true);
    let mut signed = sign_compact_jws_with_provider(&request, |_, input| {
        signer
            .sign(input)
            .map(Zeroizing::new)
            .map_err(|error| error.with_reason(Reason::SigningFailed))
    })?;
    CompactJwt::from_input(
        JoseJwsInspectRequest::default().with_compact(core::mem::take(&mut signed.compact)),
    )
}

fn encode_json<T: Serialize>(value: &T) -> OauthResult<Zeroizing<Vec<u8>>> {
    encode_bounded_json(value, MAX_COMPACT_JWT_BYTES)
}

pub(crate) fn encode_bounded_json<T: Serialize>(
    value: &T,
    capacity: usize,
) -> OauthResult<Zeroizing<Vec<u8>>> {
    // A fixed slice keeps partially serialized data in one wiping allocation,
    // including when a caller's serializer fails or exceeds its limit.
    let mut bytes = Zeroizing::new(vec![0; capacity]);
    let mut writer = Cursor::new(bytes.as_mut_slice());
    serde_json::to_writer(&mut writer, value).map_err(|error| {
        let reason = if error.io_error_kind() == Some(ErrorKind::WriteZero) {
            Reason::InvalidString
        } else {
            Reason::InvalidJson
        };
        OauthError::new(reason)
    })?;
    let len =
        usize::try_from(writer.position()).map_err(|_| OauthError::new(Reason::InvalidString))?;
    bytes.truncate(len);
    Ok(bytes)
}

/// Decodes a compact JWT header and payload without authenticating them.
pub fn decode_compact_jwt<H, P>(jwt: &CompactJwt) -> OauthResult<(H, P, Vec<u8>)>
where
    H: DeserializeOwned,
    P: DeserializeOwned,
{
    let mut parsed = inspect_compact_jws(&jwt.input)?;
    let (header, payload) = decode_json_parts(&parsed)?;
    let mut signature = core::mem::take(&mut parsed.signature).into_zeroizing();
    Ok((header, payload, core::mem::take(&mut *signature)))
}

pub(crate) fn verify_compact_jwt<H, P, T>(
    jwt: &CompactJwt,
    allow_embedded_jwk: bool,
    verify: impl FnOnce(H, P, &[u8], &[u8]) -> OauthResult<T>,
) -> OauthResult<T>
where
    H: DeserializeOwned,
    P: DeserializeOwned,
{
    let request = JoseJwsVerifyWithProviderRequest::default()
        .with_input(jwt.input.clone())
        .with_allow_embedded_jwk(allow_embedded_jwk);
    let (_, verified) = verify_compact_jws_with_provider(&request, |_, signing_input, parsed| {
        let (header, payload) = decode_json_parts(parsed)?;
        verify(header, payload, signing_input, &parsed.signature)
    })?;
    Ok(verified)
}

fn decode_json_parts<H, P>(parsed: &JoseInspectedCompactJws) -> OauthResult<(H, P)>
where
    H: DeserializeOwned,
    P: DeserializeOwned,
{
    let header_bytes = parsed.protected_header_json.as_slice();
    let payload_bytes = parsed.payload.as_slice();
    validate_strict_json(header_bytes)?;
    validate_strict_json(payload_bytes)?;
    let header =
        serde_json::from_slice(header_bytes).map_err(|_| OauthError::new(Reason::InvalidJson))?;
    let payload =
        serde_json::from_slice(payload_bytes).map_err(|_| OauthError::new(Reason::InvalidJson))?;
    Ok((header, payload))
}

fn compact_limit() -> OauthResult<u32> {
    u32::try_from(MAX_COMPACT_JWT_BYTES).map_err(|_| OauthError::new(Reason::InvalidString))
}

impl From<JoseWireError> for OauthError {
    fn from(error: JoseWireError) -> Self {
        let reason = match error.reason() {
            JoseErrorReason::CommonResourceLimitExceeded
            | JoseErrorReason::CommonLengthOverflow => Reason::InvalidString,
            JoseErrorReason::JwsBadRawSignature => Reason::SigningFailed,
            _ => Reason::InvalidJson,
        };
        Self::with_upstream(
            reason,
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                reason.into(),
            ),
        )
    }
}
