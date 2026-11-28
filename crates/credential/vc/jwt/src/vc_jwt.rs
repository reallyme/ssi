// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::GuardedBytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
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

/// Wipe-owning claims returned after legacy VC-JWT verification.
///
/// String fields expose their contents by borrow. The same generated message
/// defines the JSON layout and wipes decoded values when it is dropped.
pub use reallyme_ssi_proto::generated::legacy_credential::LegacyVcJwtPayload as GuardedVcJwtClaims;

/// VC-JWT payload.
///
/// Registered JWT claims identify the parties and validity interval. The
/// credential is carried as canonical CBOR bytes, with optional protobuf bytes
/// for dual-format transport. Subject claim values remain protected by the
/// credential's Merkle commitment and are not copied into this payload.
///
/// This compatibility type supports construction through public fields.
/// Verification returns [`GuardedVcJwtClaims`], whose fields wipe automatically.
#[derive(Clone, Zeroize)]
pub struct VcJwtPayload {
    /// Issuer identifier carried by `iss`.
    pub iss: String,
    /// Subject identifier carried by `sub`.
    pub sub: String,

    /// Earliest accepted time from the registered `nbf` claim.
    pub nbf: Option<i64>,
    /// Expiration time from the registered `exp` claim.
    pub exp: Option<i64>,
    /// Issuance time from the registered `iat` claim.
    pub iat: Option<i64>,
    /// Optional JWT identifier carried by `jti`.
    pub jti: Option<String>,

    /// Base64url-encoded canonical CBOR signed-envelope wrapper.
    pub vc_se: String,

    /// Optional base64url-encoded protobuf representation.
    pub vc_proto: Option<String>,
}

impl fmt::Debug for VcJwtPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VcJwtPayload([REDACTED])")
    }
}

impl Serialize for VcJwtPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        GuardedVcJwtClaims {
            iss: self.iss.clone().into(),
            sub: self.sub.clone().into(),
            nbf: self.nbf,
            exp: self.exp,
            iat: self.iat,
            jti: self.jti.clone().map(Into::into),
            vc_se: self.vc_se.clone().into(),
            vc_proto: self.vc_proto.clone().map(Into::into),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VcJwtPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        GuardedVcJwtClaims::deserialize(deserializer).map(Self::from)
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

/// Encodes and signs a VC-JWT.
///
/// - Uses `envelopes-jwt::encode_signed_jwt` for signing.
/// - Embeds the signed VC envelope as `vc_se` (base64url).
/// - Optionally embeds `vc_proto`.
pub fn encode_vc_jwt(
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

/// Encodes a VC-JWT through an external signing provider.
pub fn encode_vc_jwt_with_signer(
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

/// Verifies and decodes a VC-JWT into its payload and canonical credential bytes.
///
/// This verifies the JWT signature using `envelopes-jwt`, validates the `exp`,
/// `nbf`, and `iat` claims against the caller-supplied verification time, and
/// then returns the decoded VC claims and bytes in wipe-on-drop owners.
/// (Reconstructing a full `CredentialEnvelope` from canonical bytes is a separate step,
/// and depends on whether the caller uses a CBOR envelope schema or protobuf schema.)
pub fn decode_verify_vc_jwt(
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
