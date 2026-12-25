// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compact JWT helpers with injected signing and verification.

use core::fmt;

use buffa::json::GuardedJsonMessage;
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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{OauthError, OauthResult, Reason};
use crate::strict_json::validate_strict_json;
use crate::validation::{validate_compact_jwt, MAX_COMPACT_JWT_BYTES};

include!("generated/jwt_models_api.rs");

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

include!("generated/jwt_methods_api.rs");

impl CompactJwt {
    fn new_impl(value: String) -> OauthResult<Self> {
        Self::from_input(JoseJwsInspectRequest::default().with_compact(value))
    }

    fn from_input(mut input: JoseJwsInspectRequest) -> OauthResult<Self> {
        validate_compact_jwt(&input.compact)?;
        input.max_compact_bytes = Some(compact_limit()?);
        Ok(Self { input })
    }

    fn as_str_impl(&self) -> &str {
        self.input.compact.as_str()
    }

    fn signing_parts_impl(&self) -> OauthResult<(&str, &str)> {
        let [signing_input, signature] = compact_jws_signing_parts(self.as_str())?;
        Ok((signing_input, signature))
    }
}

include!("generated/jwt_providers_api.rs");

fn sign_compact_jwt_impl<H, P>(
    header: &H,
    payload: &P,
    signer: &dyn JwtSigner,
) -> OauthResult<CompactJwt>
where
    H: GuardedJsonMessage,
    P: GuardedJsonMessage,
{
    let mut header_json = encode_bounded_json(header, MAX_COMPACT_JWT_BYTES)?;
    let mut payload_json = encode_bounded_json(payload, MAX_COMPACT_JWT_BYTES)?;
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

pub(crate) fn encode_bounded_json<T: GuardedJsonMessage>(
    value: &T,
    capacity: usize,
) -> OauthResult<Zeroizing<Vec<u8>>> {
    value.guarded_json_bytes(capacity).map_err(|error| {
        let reason = match error {
            buffa::json::JsonEncodeError::LimitExceeded => Reason::InvalidString,
            _ => Reason::InvalidJson,
        };
        OauthError::new(reason)
    })
}

fn decode_compact_jwt_impl<H, P>(jwt: &CompactJwt) -> OauthResult<(H, P, Vec<u8>)>
where
    H: buffa::Message + DeserializeOwned,
    P: buffa::Message + DeserializeOwned,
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
    H: buffa::Message + DeserializeOwned,
    P: buffa::Message + DeserializeOwned,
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
    H: buffa::Message + DeserializeOwned,
    P: buffa::Message + DeserializeOwned,
{
    let header_bytes = parsed.protected_header_json.as_slice();
    let payload_bytes = parsed.payload.as_slice();
    validate_strict_json(header_bytes)?;
    validate_strict_json(payload_bytes)?;
    let options = buffa::DecodeOptions::new().with_max_message_size(MAX_COMPACT_JWT_BYTES);
    let header = options
        .decode_json_from_slice(header_bytes)
        .map_err(|_| OauthError::new(Reason::InvalidJson))?;
    let payload = options
        .decode_json_from_slice(payload_bytes)
        .map_err(|_| OauthError::new(Reason::InvalidJson))?;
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
