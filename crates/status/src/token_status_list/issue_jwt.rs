// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(any(feature = "native", feature = "wasm"))]
use reallyme_crypto::jwk::Jwk;
#[cfg(any(feature = "native", feature = "wasm"))]
use reallyme_crypto::signer::Signer;
#[cfg(any(feature = "native", feature = "wasm"))]
use reallyme_jose::jwt::{
    encode_signed_jwt_with_header_options, encode_signed_jwt_with_signer_and_header_options,
    JwtHeaderEncodeOptions,
};

use super::compress::decompress_status_bytes;
use super::model::{
    TokenStatusListClaims, TokenStatusListError, TokenStatusListInvalidReason,
    MAX_STATUS_URI_BYTES, STATUS_LIST_JWT_TYPE,
};
use zeroize::Zeroizing;

/// Status bytes decoded once during claim validation.
pub(crate) struct DecodedStatusList {
    /// ZLIB-compressed status bytes as carried by the token.
    pub(crate) compressed: Zeroizing<Vec<u8>>,
    /// Decompressed packed status bytes.
    pub(crate) packed: Zeroizing<Vec<u8>>,
}

/// Validate claims and return the decoded status list so callers never
/// decompress the same list twice.
pub(crate) fn validate_claims(
    claims: &TokenStatusListClaims,
) -> Result<DecodedStatusList, TokenStatusListError> {
    let compressed = Zeroizing::new(
        reallyme_codec::base64url::base64url_to_bytes(&claims.status_list.lst).map_err(
            |error| {
                TokenStatusListError::Upstream(
                    identity_core_primitives::map_codec_error::base64url(
                        error,
                        ({
                            TokenStatusListError::InvalidInput(
                                TokenStatusListInvalidReason::InvalidCompressedList,
                            )
                        })
                        .into(),
                    ),
                )
            },
        )?,
    );
    let packed = validate_claims_with_compressed(claims, &compressed)?;
    Ok(DecodedStatusList { compressed, packed })
}

/// Validate claims whose compressed status bytes were already decoded,
/// returning the decompressed packed status bytes.
pub(crate) fn validate_claims_with_compressed(
    claims: &TokenStatusListClaims,
    compressed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    if !matches!(
        claims.profile,
        super::model::TokenStatusListProfile::IetfDraft21
    ) {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::UnsupportedProfile,
        ));
    }
    validate_uri(&claims.sub)?;
    if let Some(uri) = claims.status_list.aggregation_uri.as_deref() {
        validate_uri(uri)?;
    }
    if !matches!(claims.status_list.bits, 1 | 2 | 4 | 8) {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidBits,
        ));
    }
    let packed = decompress_status_bytes(compressed, claims.status_list.bits)?;
    if claims.exp.is_some_and(|expires| expires <= claims.iat)
        || claims.ttl.is_some_and(|ttl| ttl == 0)
    {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidTimeClaims,
        ));
    }
    Ok(packed)
}

fn validate_uri(value: &str) -> Result<(), TokenStatusListError> {
    let valid_length = !value.is_empty() && value.len() <= MAX_STATUS_URI_BYTES;
    let parsed = url::Url::parse(value);
    let is_absolute = parsed.is_ok();
    if let Ok(uri) = parsed {
        drop(Zeroizing::new(String::from(uri)));
    }
    if !valid_length || !is_absolute {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidUri,
        ));
    }
    Ok(())
}

include!("generated/issue_jwt_providers_api.rs");

#[cfg(any(feature = "native", feature = "wasm"))]
fn issue_token_status_list_jwt_impl(
    claims: &TokenStatusListClaims,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
) -> Result<String, TokenStatusListError> {
    let _validated = validate_claims(claims)?;
    encode_signed_jwt_with_header_options(
        &reallyme_ssi_proto::generated::legacy_token_status::LegacyTokenStatusListClaims::from(
            claims,
        ),
        issuer_jwk,
        issuer_private_key,
        &JwtHeaderEncodeOptions::new(Some(STATUS_LIST_JWT_TYPE.to_owned())),
    )
    .map_err(|error| {
        TokenStatusListError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            TokenStatusListError::Authentication.into(),
        ))
    })
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn issue_token_status_list_jwt_with_signer_impl(
    claims: &TokenStatusListClaims,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
) -> Result<String, TokenStatusListError> {
    let _validated = validate_claims(claims)?;
    encode_signed_jwt_with_signer_and_header_options(
        &reallyme_ssi_proto::generated::legacy_token_status::LegacyTokenStatusListClaims::from(
            claims,
        ),
        issuer_jwk,
        signer,
        &JwtHeaderEncodeOptions::new(Some(STATUS_LIST_JWT_TYPE.to_owned())),
    )
    .map_err(|error| {
        TokenStatusListError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            TokenStatusListError::Authentication.into(),
        ))
    })
}
