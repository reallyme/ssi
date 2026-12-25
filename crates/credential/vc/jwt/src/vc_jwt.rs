// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::GuardedBytes;
use zeroize::{Zeroize, Zeroizing};

use codec_base64url::{base64url_to_bytes, bytes_to_base64url};

use crypto_signer::Signer;
use envelopes_jwk::Jwk;
use envelopes_jwt::jwt::{
    decode_verify_jwt_signature_only, encode_signed_jwt, encode_signed_jwt_with_signer,
};

use reallyme_credential::committed::{
    model::CredentialEnvelope, signed_envelope::encode_signed_envelope_cbor,
};

use crate::validate_temporal::{validate_vc_jwt_temporal_claims, validate_verification_options};
use crate::{VcJwtError, VcJwtVerificationOptions};

include!("generated/vc_jwt_symbols_api.rs");

include!("generated/vc_jwt_result_api.rs");

impl fmt::Debug for VcJwtPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VcJwtPayload([REDACTED])")
    }
}

impl From<&VcJwtPayload> for GuardedVcJwtClaims {
    fn from(value: &VcJwtPayload) -> Self {
        GuardedVcJwtClaims {
            iss: value.iss.clone().into(),
            sub: value.sub.clone().into(),
            nbf: value.nbf,
            exp: value.exp,
            iat: value.iat,
            jti: value.jti.clone().map(Into::into),
            vc_se: value.vc_se.clone().into(),
            vc_proto: value.vc_proto.clone().map(Into::into),
        }
    }
}

impl From<GuardedVcJwtClaims> for VcJwtPayload {
    fn from(payload: GuardedVcJwtClaims) -> Self {
        Self {
            iss: payload.iss.as_ref().to_owned(),
            sub: payload.sub.as_ref().to_owned(),
            nbf: payload.nbf,
            exp: payload.exp,
            iat: payload.iat,
            jti: payload.jti.as_deref().map(str::to_owned),
            vc_se: payload.vc_se.as_ref().to_owned(),
            vc_proto: payload.vc_proto.as_deref().map(str::to_owned),
        }
    }
}

fn build_payload(
    envelope: &CredentialEnvelope,
    issuer_did: &str,
    subject_id: &str,
    vc_proto_bytes: Option<&[u8]>,
) -> Result<GuardedVcJwtClaims, VcJwtError> {
    let se_bytes = Zeroizing::new(
        encode_signed_envelope_cbor(envelope)
            .map_err(|source| VcJwtError::from_component(source, VcJwtError::VcCore))?,
    );
    Ok(GuardedVcJwtClaims {
        iss: issuer_did.to_owned().into(),
        sub: subject_id.to_owned().into(),
        nbf: Some(envelope.valid_from),
        exp: Some(envelope.valid_until),
        iat: None,
        jti: None,
        vc_se: bytes_to_base64url(&se_bytes).into(),
        vc_proto: vc_proto_bytes.map(|bytes| bytes_to_base64url(bytes).into()),
    })
}

include!("generated/vc_jwt_operations_api.rs");

fn encode_vc_jwt_impl(
    envelope: &CredentialEnvelope,
    issuer_did: &str,
    subject_id: &str,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
    vc_proto_bytes: Option<&[u8]>,
) -> Result<String, VcJwtError> {
    let payload = build_payload(envelope, issuer_did, subject_id, vc_proto_bytes)?;
    encode_signed_jwt(&payload, issuer_jwk, issuer_private_key).map_err(|error| {
        VcJwtError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            VcJwtError::Jwt.into(),
        ))
    })
}

include!("generated/vc_jwt_methods_api.rs");

fn encode_vc_jwt_with_signer_impl(
    envelope: &CredentialEnvelope,
    issuer_did: &str,
    subject_id: &str,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    vc_proto_bytes: Option<&[u8]>,
) -> Result<String, VcJwtError> {
    let payload = build_payload(envelope, issuer_did, subject_id, vc_proto_bytes)?;
    encode_signed_jwt_with_signer(&payload, issuer_jwk, signer).map_err(|error| {
        VcJwtError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            VcJwtError::Jwt.into(),
        ))
    })
}

fn decode_verify_vc_jwt_impl(
    jwt: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    options: &VcJwtVerificationOptions,
) -> Result<(GuardedVcJwtClaims, GuardedBytes), VcJwtError> {
    validate_verification_options(options)?;

    let payload: GuardedVcJwtClaims =
        decode_verify_jwt_signature_only(jwt, issuer_jwk, issuer_public_key).map_err(|error| {
            VcJwtError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                VcJwtError::Jwt.into(),
            ))
        })?;

    validate_vc_jwt_temporal_claims(&payload, options)?;

    if payload.vc_se.is_empty() {
        return Err(VcJwtError::MissingField);
    }

    let se_bytes = GuardedBytes::from(base64url_to_bytes(&payload.vc_se).map_err(|error| {
        VcJwtError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (VcJwtError::Base64Url).into(),
        ))
    })?);

    Ok((payload, se_bytes))
}
