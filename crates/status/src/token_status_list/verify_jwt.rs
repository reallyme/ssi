// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::{
    base64::{base64_to_bytes, bytes_to_base64},
    base64url::base64url_to_bytes,
};
use reallyme_crypto::jwk::proto_options::ProtectedJwk;
use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_jose::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, JwtHeaderValidationOptions,
    MAX_COMPACT_JWT_BYTES,
};
use reallyme_ssi_proto::generated::legacy_token_status::TokenStatusX5cProtectedHeader;
use zeroize::Zeroizing;

use super::check_freshness::check_freshness;
use super::issue_jwt::validate_claims;
use super::model::{
    TokenStatusListClaims, TokenStatusListError, TokenStatusListFreshnessPolicy,
    VerifiedTokenStatusList, MAX_TOKEN_STATUS_X5C_CERTIFICATES,
    MAX_TOKEN_STATUS_X5C_CERTIFICATE_BYTES, MAX_TOKEN_STATUS_X5C_CHAIN_BYTES,
    STATUS_LIST_JWT_MEDIA_TYPE, STATUS_LIST_JWT_TYPE,
};

use super::model::starts_with_json_object;

const ACCEPTED_TYPES: &[&str] = &[STATUS_LIST_JWT_TYPE];
const MAX_X5C_PROTECTED_HEADER_BYTES: usize = 524_288;
const MAX_X5C_PROTECTED_HEADER_ENCODED_BYTES: usize = 699_052;
const MAX_X5C_CERTIFICATE_ENCODED_BYTES: usize = 87_384;

/// Verify, validate, and decompress a compact Token Status List JWT.
///
/// `freshness` bounds how long after `iat` the list is accepted, honoring a
/// shorter `ttl` claim; see [`TokenStatusListFreshnessPolicy`].
pub fn verify_token_status_list_jwt(
    jwt: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    let claims: TokenStatusListClaims = decode_verify_jwt_signature_only_with_header_validation(
        jwt,
        issuer_jwk,
        issuer_public_key,
        &JwtHeaderValidationOptions::new(false, false, ACCEPTED_TYPES),
    )
    .map_err(|error| {
        TokenStatusListError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            TokenStatusListError::Authentication.into(),
        ))
    })?;
    finish_verification(claims, expected_status_list_uri, now_unix, freshness)
}

/// Verify a compact Token Status List JWT through its protected `x5c` path.
///
/// The resolver receives the exact decoded DER chain in leaf-first order and
/// the caller's verification time. It must perform complete X.509 path,
/// profile, purpose, and time validation against deployment-controlled trust
/// anchors. Returning `None` rejects the path; returning bytes asserts that
/// they are the authenticated leaf certificate's P-256 SEC1 public key.
///
/// The presented chain is never treated as a trust source. This function
/// accepts only `alg`, `typ`, and `x5c` protected members, canonicalizes the
/// resolver's key through a validated P-256 JWK, and then binds that key to the
/// JWS signature before applying the ordinary subject and freshness checks.
pub fn verify_token_status_list_jwt_with_x5c(
    jwt: &str,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<Vec<u8>>,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    verify_certificate_jwt(
        jwt,
        certificate_path_resolver,
        expected_status_list_uri,
        now_unix,
        freshness,
        HeaderProfile::Certificate,
    )
}

/// Verify a status JWT whose protected header may repeat the certified key as a public JWK.
///
/// The resolver has the same trust obligations as in [`verify_token_status_list_jwt_with_x5c`].
/// The additional representation is a constraint, never a source of key material.
/// Only an ES256 signing key with the same chain and affine coordinates is accepted.
pub fn verify_token_status_list_jwt_with_bound_jwk(
    jwt: &str,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<Vec<u8>>,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    verify_certificate_jwt(
        jwt,
        certificate_path_resolver,
        expected_status_list_uri,
        now_unix,
        freshness,
        HeaderProfile::BoundJwk,
    )
}

enum HeaderProfile {
    Certificate,
    BoundJwk,
}

fn verify_certificate_jwt(
    jwt: &str,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<Vec<u8>>,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
    profile: HeaderProfile,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    let protected = decode_protected_header(jwt)?;
    let (header, binding) =
        match serde_json::from_slice::<TokenStatusX5cProtectedHeader>(&protected) {
            Ok(header) => (header, None),
            Err(_) if matches!(profile, HeaderProfile::BoundJwk) => {
                let (header, binding) = super::bound_status_key::parse(&protected)?;
                (header, Some(binding))
            }
            Err(_) => return Err(TokenStatusListError::InvalidCertificateChain),
        };
    let certificate_chain = decode_certificate_chain(&header)?;
    let leaf_public_key = Zeroizing::new(
        certificate_path_resolver(&certificate_chain, now_unix)
            .ok_or(TokenStatusListError::CertificatePathRejected)?,
    );
    let issuer_jwk = ProtectedJwk::try_from(Jwk::Ec(
        p256_public_key_to_jwk(
            &leaf_public_key,
            JwkOptions {
                alg: true,
                use_sig: true,
                use_enc: false,
                kid: None,
            },
        )
        .map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    error.reason(),
                    (TokenStatusListError::InvalidCertificateKey).into(),
                ),
            )
        })?,
    ))
    .map_err(|error| {
        TokenStatusListError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                error.reason(),
                (TokenStatusListError::InvalidCertificateKey).into(),
            ),
        )
    })?;
    if let Some(binding) = binding {
        binding.check(issuer_jwk.as_jwk())?;
    }
    // Re-derive the bytes from the JWK. This validates the curve point and
    // gives JOSE one canonical compressed encoding for key/header binding.
    let canonical_public_key =
        Zeroizing::new(issuer_jwk.as_jwk().public_key_bytes().map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    error.reason(),
                    (TokenStatusListError::InvalidCertificateKey).into(),
                ),
            )
        })?);
    let claims: TokenStatusListClaims = decode_verify_jwt_signature_only_with_header_validation(
        jwt,
        issuer_jwk.as_jwk(),
        &canonical_public_key,
        &JwtHeaderValidationOptions::new(false, true, ACCEPTED_TYPES),
    )
    .map_err(|error| {
        TokenStatusListError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            TokenStatusListError::Authentication.into(),
        ))
    })?;
    finish_verification(claims, expected_status_list_uri, now_unix, freshness)
}

fn decode_protected_header(jwt: &str) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    if jwt.is_empty() || jwt.len() > MAX_COMPACT_JWT_BYTES {
        return Err(TokenStatusListError::InvalidCertificateChain);
    }
    use reallyme_jose::api::contract::{
        JoseJwsTransportCharacterPolicy as Characters, JoseJwsTransportFrameBudgets,
        JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
    };
    use reallyme_jose::jws::transport::{
        frame_compact_jws_unauthenticated, FrameCompactJwsRequest,
    };
    let limit = u64::try_from(reallyme_jose::jws::MAX_COMPACT_JWS_BYTES)
        .map_err(|_| TokenStatusListError::InvalidCertificateChain)?;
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
        TokenStatusListError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            TokenStatusListError::InvalidCertificateChain.into(),
        ))
    })?;
    let protected = parts.protected_header();
    if protected.len() > MAX_X5C_PROTECTED_HEADER_ENCODED_BYTES {
        return Err(TokenStatusListError::InvalidCertificateChain);
    }
    let protected = Zeroizing::new(base64url_to_bytes(protected).map_err(|error| {
        TokenStatusListError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (TokenStatusListError::InvalidCertificateChain).into(),
        ))
    })?);
    // JOSE requires named parameters. Reject positional arrays before either
    // generated projection sees them, even if its decoder accepts sequences.
    if protected.len() > MAX_X5C_PROTECTED_HEADER_BYTES || !starts_with_json_object(&protected) {
        return Err(TokenStatusListError::InvalidCertificateChain);
    }
    Ok(protected)
}

fn decode_certificate_chain(
    header: &TokenStatusX5cProtectedHeader,
) -> Result<Zeroizing<Vec<Vec<u8>>>, TokenStatusListError> {
    // JOSE permits the application/ shorthand and ASCII case-insensitive media
    // types. Apply that same admission rule before resolving a certificate path.
    let media_type = header.typ.as_ref();
    let valid_type = STATUS_LIST_JWT_TYPE.eq_ignore_ascii_case(media_type)
        || STATUS_LIST_JWT_MEDIA_TYPE.eq_ignore_ascii_case(media_type);
    if header.alg.as_ref() != "ES256" || !valid_type {
        return Err(TokenStatusListError::InvalidCertificateChain);
    }
    let encoded_chain = &header.x5c;
    if encoded_chain.is_empty() || encoded_chain.len() > MAX_TOKEN_STATUS_X5C_CERTIFICATES {
        return Err(TokenStatusListError::InvalidCertificateChain);
    }

    let mut aggregate_length = 0_usize;
    let mut chain = Zeroizing::new(Vec::with_capacity(encoded_chain.len()));
    for encoded_certificate in encoded_chain.iter() {
        if encoded_certificate.is_empty()
            || encoded_certificate.len() > MAX_X5C_CERTIFICATE_ENCODED_BYTES
        {
            return Err(TokenStatusListError::InvalidCertificateChain);
        }
        let mut certificate =
            Zeroizing::new(base64_to_bytes(encoded_certificate).map_err(|error| {
                TokenStatusListError::Upstream(identity_core_primitives::map_codec_error::base64(
                    error,
                    (TokenStatusListError::InvalidCertificateChain).into(),
                ))
            })?);
        if certificate.is_empty()
            || certificate.len() > MAX_TOKEN_STATUS_X5C_CERTIFICATE_BYTES
            || Zeroizing::new(bytes_to_base64(&certificate)).as_str()
                != encoded_certificate.as_ref()
        {
            return Err(TokenStatusListError::InvalidCertificateChain);
        }
        aggregate_length = aggregate_length
            .checked_add(certificate.len())
            .ok_or(TokenStatusListError::InvalidCertificateChain)?;
        if aggregate_length > MAX_TOKEN_STATUS_X5C_CHAIN_BYTES {
            return Err(TokenStatusListError::InvalidCertificateChain);
        }
        chain.push(core::mem::take(&mut *certificate));
    }
    Ok(chain)
}

fn finish_verification(
    claims: TokenStatusListClaims,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    let mut decoded = validate_claims(&claims)?;
    if claims.sub != expected_status_list_uri {
        return Err(TokenStatusListError::SubjectMismatch);
    }
    check_freshness(&claims, now_unix, freshness)?;
    Ok(VerifiedTokenStatusList {
        claims,
        packed_statuses: core::mem::take(&mut *decoded.packed),
    })
}
