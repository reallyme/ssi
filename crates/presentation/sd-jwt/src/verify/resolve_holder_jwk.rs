// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::base64url_to_bytes;
use envelopes_jwk::proto_options::ProtectedJwk;
use envelopes_jwk::{
    ed25519_public_key_to_jwk, p256_public_key_to_jwk, secp256k1_public_key_to_jwk, Jwk, JwkOptions,
};
use reallyme_credential::committed::model::CredentialAlgorithm;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::Zeroizing;

use super::{MAX_KB_JWT_BYTES, MAX_KB_JWT_HEADER_ENCODED_BYTES};
use crate::error::SdJwtVpError;

pub(super) fn jwk_for_public_key_for_jwt_alg(
    jwt: &str,
    public_key: &[u8],
    expected_algorithm: CredentialAlgorithm,
) -> Result<ProtectedJwk, SdJwtVpError> {
    if jwt.len() > MAX_KB_JWT_BYTES {
        return Err(SdJwtVpError::ResourceLimit);
    }

    // Header inspection selects the key shape; the strict JWT verifier still authenticates it.
    use envelopes_jwt::api::contract::{
        JoseJwsTransportCharacterPolicy as Characters, JoseJwsTransportFrameBudgets,
        JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
    };
    use envelopes_jwt::jws::transport::{
        frame_compact_jws_unauthenticated, FrameCompactJwsRequest,
    };
    let limit = u64::try_from(MAX_KB_JWT_BYTES).map_err(|_| SdJwtVpError::Crypto)?;
    let member = || {
        JoseJwsTransportMemberPolicy::default()
            .with_characters(Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_OPAQUE_UTF8)
            .with_allow_empty(false)
    };
    let policy = JoseJwsTransportPolicy::default()
        .with_protected_header(member())
        .with_payload(member())
        .with_signature(member());
    let budgets = JoseJwsTransportFrameBudgets::default().with_max_input_bytes(limit);
    let parts = frame_compact_jws_unauthenticated(&FrameCompactJwsRequest {
        compact: jwt,
        policy: &policy,
        budgets: &budgets,
    })
    .map_err(|error| {
        SdJwtVpError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            SdJwtVpError::Crypto.into(),
        ))
    })?;
    let h = parts.protected_header();
    if h.len() > MAX_KB_JWT_HEADER_ENCODED_BYTES {
        return Err(SdJwtVpError::ResourceLimit);
    }
    let header_bytes = Zeroizing::new(base64url_to_bytes(h).map_err(|error| {
        SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtVpError::Crypto).into(),
        ))
    })?);

    let header: LegacyJsonValue =
        serde_json::from_slice(&header_bytes).map_err(|_| SdJwtVpError::Crypto)?;
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or(SdJwtVpError::Crypto)?;

    // Build a matching JWK for algorithm/key-shape compatibility checks.
    let options = JwkOptions {
        alg: true,
        use_sig: true,
        use_enc: false,
        // Install the correlating identifier only after key construction has
        // transferred to its protected owner, including all failure paths.
        kid: None,
    };

    let native = match (expected_algorithm, alg) {
        (CredentialAlgorithm::Ed25519, "EdDSA") => Ok(Jwk::Okp(
            ed25519_public_key_to_jwk(public_key, options)
                .map_err(|error| {
                    SdJwtVpError::Upstream(
                        reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                            error.reason(),
                            (SdJwtVpError::Crypto).into(),
                        ),
                    )
                })?
                .into(),
        )),
        (CredentialAlgorithm::P256, "ES256") => Ok(Jwk::Ec(
            p256_public_key_to_jwk(public_key, options).map_err(|error| {
                SdJwtVpError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                        error.reason(),
                        (SdJwtVpError::Crypto).into(),
                    ),
                )
            })?,
        )),
        (CredentialAlgorithm::Secp256k1, "ES256K") => Ok(Jwk::Ec(
            secp256k1_public_key_to_jwk(public_key, options).map_err(|error| {
                SdJwtVpError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                        error.reason(),
                        (SdJwtVpError::Crypto).into(),
                    ),
                )
            })?,
        )),
        _ => Err(SdJwtVpError::Crypto),
    }?;
    ProtectedJwk::try_from(native)
        .and_then(|key| key.with_key_id(header.get("kid").and_then(LegacyJsonValue::as_str)))
        .map_err(|_| SdJwtVpError::Crypto)
}
