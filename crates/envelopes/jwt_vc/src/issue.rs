// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::jwk::Jwk;
use reallyme_crypto::signer::Signer;
use reallyme_jose::jwt::{
    encode_signed_jwt_with_header_options, encode_signed_jwt_with_signer_and_header_options,
    JwtHeaderEncodeOptions,
};
use reallyme_ssi_proto::generated::legacy_credential::LegacyJwtVcPayload;

use crate::{validate_jwt_vc_claims, JwtVcEnvelopeError, JwtVcPayload};

const JWT_VC_JSON_TYP: &str = "vc+jwt";

include!("generated/issue_result_api.rs");

impl core::fmt::Debug for JwtVcIssueInput<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("JwtVcIssueInput([REDACTED])")
    }
}

include!("generated/issue_operations_api.rs");

fn issue_jwt_vc_impl(input: &JwtVcIssueInput<'_>) -> Result<String, JwtVcEnvelopeError> {
    if input.issuer_private_key.is_empty() {
        return Err(JwtVcEnvelopeError::InvalidInput);
    }

    let payload = build_payload(input)?;
    encode_signed_jwt_with_header_options(
        &LegacyJwtVcPayload::from(&payload),
        input.issuer_jwk,
        input.issuer_private_key,
        &JwtHeaderEncodeOptions::new(Some(JWT_VC_JSON_TYP.to_owned())),
    )
    .map_err(JwtVcEnvelopeError::from)
}

include!("generated/issue_methods_api.rs");

fn issue_jwt_vc_with_signer_impl(
    input: &JwtVcIssueInput<'_>,
    signer: &dyn Signer,
) -> Result<String, JwtVcEnvelopeError> {
    let payload = build_payload(input)?;
    encode_signed_jwt_with_signer_and_header_options(
        &LegacyJwtVcPayload::from(&payload),
        input.issuer_jwk,
        signer,
        &JwtHeaderEncodeOptions::new(Some(JWT_VC_JSON_TYP.to_owned())),
    )
    .map_err(JwtVcEnvelopeError::from)
}

fn build_payload(input: &JwtVcIssueInput<'_>) -> Result<JwtVcPayload, JwtVcEnvelopeError> {
    if input.issuer.is_empty() || input.subject.is_empty() || input.credential_cbor.is_empty() {
        return Err(JwtVcEnvelopeError::InvalidInput);
    }

    if let Some(proto) = input.credential_proto {
        if proto.is_empty() {
            return Err(JwtVcEnvelopeError::InvalidInput);
        }
    }

    let payload = JwtVcPayload {
        iss: input.issuer.to_owned(),
        sub: input.subject.to_owned(),
        nbf: input.not_before_unix,
        exp: input.expires_at_unix,
        iat: None,
        jti: input.jwt_id.map(str::to_owned),
        credential_cbor: bytes_to_base64url(input.credential_cbor),
        credential_proto: input.credential_proto.map(bytes_to_base64url),
    };
    validate_jwt_vc_claims(&payload)?;

    Ok(payload)
}
