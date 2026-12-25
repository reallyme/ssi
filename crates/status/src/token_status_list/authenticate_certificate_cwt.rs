// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_verify1_with_x5chain_and_exact_algorithm, CosePolicy, CoseSignatureAlgorithm, CoseType,
    X5ChainHeaderPlacement,
};
use zeroize::Zeroizing;

use super::{
    certificate_list_model::IDENTIFIER_LIST_CWT_MEDIA_TYPE,
    model::{TokenStatusListError, MAX_TOKEN_STATUS_CWT_BYTES, STATUS_LIST_CWT_MEDIA_TYPE},
};

#[non_exhaustive]
pub(super) enum ListKind {
    Status,
    Identifier,
}

pub(super) fn authenticate(
    cwt: &[u8],
    kind: ListKind,
    expected_algorithm: CoseSignatureAlgorithm,
    resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<Zeroizing<Vec<u8>>>,
    now_unix: u64,
) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    let policy = CosePolicy::new()
        .with_require_tagged_sign1(true)
        .allow_cose_algorithm(expected_algorithm)
        .map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    TokenStatusListError::Authentication.into(),
                ),
            )
        })?
        .with_max_cose_sign1_bytes(MAX_TOKEN_STATUS_CWT_BYTES);
    let mut path_rejected = false;
    let verified =
        cose_verify1_with_x5chain_and_exact_algorithm(cwt, &policy, |algorithm, chain| {
            if algorithm != expected_algorithm {
                return None;
            }
            let Some(mut key) = resolver(chain, now_unix) else {
                path_rejected = true;
                return None;
            };
            // The shared verifier immediately wraps this move in its protected
            // key-resolution owner; the certificate path is never a trust anchor.
            Some(core::mem::take(&mut *key))
        })
        .map_err(|error| {
            if path_rejected {
                TokenStatusListError::CertificatePathRejected
            } else {
                TokenStatusListError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                        error.reason(),
                        TokenStatusListError::Authentication.into(),
                    ),
                )
            }
        })?;
    let expected_type = match kind {
        ListKind::Status => STATUS_LIST_CWT_MEDIA_TYPE,
        ListKind::Identifier => IDENTIFIER_LIST_CWT_MEDIA_TYPE,
    };
    if verified.x5chain_header_placement != X5ChainHeaderPlacement::Protected
        || !matches!(verified.cose_type.as_ref(), Some(CoseType::MediaType(value)) if value == expected_type)
    {
        return Err(TokenStatusListError::Authentication);
    }
    Ok(verified.payload)
}
