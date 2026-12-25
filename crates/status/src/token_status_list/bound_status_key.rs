// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::jwk::Jwk;
use reallyme_ssi_proto::generated::legacy_token_status::TokenStatusX5cProtectedHeader;
use reallyme_ssi_proto::generated::proto::identity::status::v1::TokenStatusBoundHeader;

use super::model::{TokenStatusListError, MAX_TOKEN_STATUS_X5C_CERTIFICATES};

// Retain the generated, zeroizing owner until certificate-path validation has
// established the key. The header can only corroborate that independent key.
pub(super) struct Binding(TokenStatusBoundHeader);

impl Binding {
    pub(super) fn check(&self, key: &Jwk) -> Result<(), TokenStatusListError> {
        let public = self
            .0
            .jwk
            .as_option()
            .ok_or(TokenStatusListError::InvalidCertificateKey)?;
        match key {
            Jwk::Ec(ec) if public.x.as_ref() == ec.x && public.y.as_ref() == ec.y => Ok(()),
            _ => Err(TokenStatusListError::InvalidCertificateKey),
        }
    }
}

pub(super) fn parse(
    bytes: &[u8],
) -> Result<(TokenStatusX5cProtectedHeader, Binding), TokenStatusListError> {
    let header: TokenStatusBoundHeader = buffa::DecodeOptions::default()
        .with_max_message_size(super::verify_jwt::MAX_X5C_PROTECTED_HEADER_BYTES)
        .decode_json_from_slice(bytes)
        .map_err(|_| TokenStatusListError::InvalidCertificateChain)?;
    let key = header
        .jwk
        .as_option()
        .ok_or(TokenStatusListError::InvalidCertificateChain)?;
    if header.x5c.is_empty()
        || header.x5c.len() > MAX_TOKEN_STATUS_X5C_CERTIFICATES
        || key.kty.as_ref() != "EC"
        || key.crv.as_ref() != "P-256"
        || key.alg.as_ref() != "ES256"
        || key.r#use.as_ref() != "sig"
        || key.x5c != header.x5c
    {
        return Err(TokenStatusListError::InvalidCertificateChain);
    }
    let mut certificate = TokenStatusX5cProtectedHeader {
        alg: header.alg.as_ref().into(),
        typ: header.typ.as_ref().into(),
        x5c: Default::default(),
    };
    for item in header.x5c.iter() {
        certificate.x5c.push(item.as_ref().into());
    }
    Ok((certificate, Binding(header)))
}
