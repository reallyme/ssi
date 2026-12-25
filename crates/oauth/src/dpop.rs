// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 9449 DPoP proof generation and validation.

use core::fmt;

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bind_attested_client_key::validate_public_signature_jwk;
use crate::error::{OauthError, OauthResult, Reason};
use crate::jwt::{decode_compact_jwt, sign_compact_jwt, verify_compact_jwt, CompactJwt, JwtSigner};
use crate::sensitive::zeroize_option;
use crate::validation::{
    normalize_uri_without_query_or_fragment, validate_asymmetric_jose_alg, validate_token,
};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::operations::constant_time::equal as constant_time_equal;
use reallyme_crypto::sha2::digest as digest_sha2_256;
use reallyme_ssi_proto::generated::legacy_oauth::{LegacyDpopClaims, LegacyDpopHeader};

#[path = "dpop_json.rs"]
mod json;

include!("generated/dpop_result_api.rs");

impl fmt::Debug for DpopHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopHeader([REDACTED])")
    }
}

impl Zeroize for DpopHeader {
    fn zeroize(&mut self) {
        self.typ.zeroize();
        self.alg.zeroize();
        self.jwk.zeroize();
    }
}

impl Drop for DpopHeader {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DpopHeader {}

include!("generated/dpop_methods_api.rs");

impl DpopHeader {
    fn new_impl(alg: String, jwk: LegacyJsonValue) -> OauthResult<Self> {
        let header = Self {
            typ: "dpop+jwt".to_owned(),
            alg,
            jwk,
        };
        validate_token(&header.alg)?;
        validate_dpop_public_jwk(&header.alg, &header.jwk)?;
        Ok(header)
    }

    fn validate_impl(&self) -> OauthResult<()> {
        if self.typ != "dpop+jwt" {
            return Err(OauthError::new(Reason::InvalidDpopProof));
        }
        validate_token(&self.alg)?;
        validate_dpop_public_jwk(&self.alg, &self.jwk)
    }
}

/// Enforces that a DPoP proof key is an asymmetric public JWK and that the
/// `alg` is a registered asymmetric signature algorithm (RFC 9449 §4.2/§4.3).
fn validate_dpop_public_jwk(alg: &str, jwk: &LegacyJsonValue) -> OauthResult<()> {
    validate_asymmetric_jose_alg(alg).map_err(|_| OauthError::new(Reason::InvalidDpopProof))?;
    // RFC 9449 §4.2 requires an asymmetric public JWK and prohibits private
    // key material. Applying the same closed member and key-family rules as
    // attestation PoP also prevents an injected verifier from selecting x5c,
    // x5u, or jku material that the RFC 7638 proof-key identity did not bind.
    validate_public_signature_jwk(jwk, Some(alg), Reason::InvalidDpopProof)
}

impl fmt::Debug for DpopClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopClaims([REDACTED])")
    }
}

impl Zeroize for DpopClaims {
    fn zeroize(&mut self) {
        self.jti.zeroize();
        self.htm.zeroize();
        self.htu.zeroize();
        zeroize_option(&mut self.ath);
        zeroize_option(&mut self.nonce);
    }
}

impl Drop for DpopClaims {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DpopClaims {}

impl DpopClaims {
    fn validate_impl(&self) -> OauthResult<()> {
        validate_token(&self.jti)?;
        validate_token(&self.htm)?;
        validate_token(&self.htu)?;
        if self.iat <= 0 {
            return Err(OauthError::new(Reason::InvalidDpopProof));
        }
        if let Some(ath) = &self.ath {
            validate_token(ath)?;
        }
        if let Some(nonce) = &self.nonce {
            validate_token(nonce)?;
        }
        Ok(())
    }
}

include!("generated/dpop_api.rs");

impl fmt::Debug for DpopProofRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopProofRequest([REDACTED])")
    }
}

impl Zeroize for DpopProofRequest {
    fn zeroize(&mut self) {
        self.method.zeroize();
        self.target_uri.zeroize();
        self.jti.zeroize();
        self.public_jwk.zeroize();
        zeroize_option(&mut self.access_token);
        zeroize_option(&mut self.nonce);
    }
}

impl Drop for DpopProofRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DpopProofRequest {}

impl DpopProofRequest {
    fn sign_impl(&self, signer: &dyn JwtSigner) -> OauthResult<DpopProof> {
        validate_token(&self.method)?;
        validate_token(&self.jti)?;
        let header = DpopHeader::new(signer.algorithm().to_owned(), self.public_jwk.clone())?;
        let mut claims = DpopClaims {
            jti: self.jti.clone(),
            htm: self.method.to_uppercase(),
            htu: String::new(),
            iat: self.iat,
            ath: self
                .access_token
                .as_ref()
                .map(|token| hash_ascii(token.as_bytes())),
            nonce: self.nonce.clone(),
        };
        claims.htu = normalize_uri_without_query_or_fragment(&self.target_uri)?;
        claims.validate()?;
        let jwt = sign_compact_jwt(
            &LegacyDpopHeader::from(&header),
            &LegacyDpopClaims::from(&claims),
            signer,
        )?;
        Ok(DpopProof { jwt })
    }
}

include!("generated/dpop_models_api.rs");

impl fmt::Debug for DpopProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopProof([REDACTED])")
    }
}

impl DpopProof {
    fn new_impl(jwt: String) -> OauthResult<Self> {
        Ok(Self {
            jwt: CompactJwt::new(jwt)?,
        })
    }

    fn as_str_impl(&self) -> &str {
        self.jwt.as_str()
    }

    fn validate_impl(
        &self,
        context: &DpopValidationContext,
        verifier: &dyn DpopVerifier,
    ) -> OauthResult<()> {
        let claims = verify_compact_jwt(
            &self.jwt,
            true,
            |header: LegacyDpopHeader, claims: LegacyDpopClaims, signing_input, signature| {
                let header = DpopHeader::from(&header);
                let claims = DpopClaims::from(&claims);
                validate_proof_claims(&header, &claims, context)?;
                verifier.verify_signature(&header, signing_input, signature)?;
                Ok(claims)
            },
        )?;
        verifier.check_replay(&claims.jti, claims.iat)
    }

    fn public_jwk_thumbprint_impl(&self) -> OauthResult<String> {
        let (header, _claims, _signature): (LegacyDpopHeader, LegacyDpopClaims, Vec<u8>) =
            decode_compact_jwt(&self.jwt)?;
        let header = DpopHeader::from(&header);
        header.validate()?;
        jwk_thumbprint(&header.jwk)
    }
}

fn validate_proof_claims(
    header: &DpopHeader,
    claims: &DpopClaims,
    context: &DpopValidationContext,
) -> OauthResult<()> {
    header.validate()?;
    claims.validate()?;
    if !claims.htm.eq_ignore_ascii_case(&context.method) {
        return Err(OauthError::new(Reason::InvalidDpopProof));
    }
    let expected_htu = Zeroizing::new(normalize_uri_without_query_or_fragment(
        &context.target_uri,
    )?);
    let observed_htu = Zeroizing::new(normalize_uri_without_query_or_fragment(&claims.htu)?);
    if observed_htu != expected_htu {
        return Err(OauthError::new(Reason::InvalidDpopProof));
    }
    if let Some(expected_nonce) = &context.nonce {
        if claims
            .nonce
            .as_ref()
            .is_none_or(|nonce| !constant_time_equal(nonce.as_bytes(), expected_nonce.as_bytes()))
        {
            return Err(OauthError::new(Reason::InvalidDpopProof));
        }
    }
    if let Some(access_token) = &context.access_token {
        // RFC 9449 protected-resource validation requires both the `ath`
        // value and confirmation that the proof key is the key to which
        // the access token is bound. An opaque token therefore needs
        // introspection (or equivalent trusted metadata) before this
        // access-token validation path can authorize the request.
        if context.confirmed_jkt.is_none() {
            return Err(OauthError::new(Reason::InvalidDpopProof));
        }
        let expected_ath = Zeroizing::new(hash_ascii(access_token.as_bytes()));
        if claims
            .ath
            .as_deref()
            .is_none_or(|ath| !constant_time_equal(ath.as_bytes(), expected_ath.as_bytes()))
        {
            return Err(OauthError::new(Reason::InvalidDpopProof));
        }
    }
    if claims.iat < context.earliest_iat || claims.iat > context.latest_iat {
        return Err(OauthError::new(Reason::InvalidDpopProof));
    }
    // RFC 9449 §4.3(12): confirm the DPoP proof key is the key the access
    // token is bound to, by comparing the RFC 7638 JWK thumbprint of the
    // proof header key against the token's confirmed `cnf.jkt`.
    if let Some(confirmed_jkt) = &context.confirmed_jkt {
        let proof_jkt = Zeroizing::new(jwk_thumbprint(&header.jwk)?);
        if !constant_time_equal(proof_jkt.as_bytes(), confirmed_jkt.as_bytes()) {
            return Err(OauthError::new(Reason::InvalidDpopProof));
        }
    }
    Ok(())
}

impl fmt::Debug for DpopValidationContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopValidationContext([REDACTED])")
    }
}

impl Zeroize for DpopValidationContext {
    fn zeroize(&mut self) {
        self.method.zeroize();
        self.target_uri.zeroize();
        zeroize_option(&mut self.access_token);
        zeroize_option(&mut self.nonce);
        zeroize_option(&mut self.confirmed_jkt);
    }
}

impl Drop for DpopValidationContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DpopValidationContext {}

include!("generated/dpop_operations_api.rs");

// Only JOSE owns the canonical encoder. Borrow the required text directly
// from the guarded message so no intermediate map holds private members.
fn thumbprint_members(
    jwk: &LegacyJsonValue,
) -> Result<
    reallyme_jose::jwk::JwkThumbprintMembers<'_>,
    reallyme_jose::jwk::JwkThumbprintErrorReason,
> {
    use reallyme_jose::jwk::{
        JwkThumbprintErrorReason as Error, JwkThumbprintMembers as Members,
        MAX_JWK_THUMBPRINT_MEMBER_BYTES,
    };
    let fields = jwk.as_object().ok_or(Error::InvalidJsonObject)?;
    let mut names = std::collections::BTreeSet::new();
    for field in &fields.members {
        if !names.insert(field.name.as_str()) || field.value.as_option().is_none() {
            return Err(Error::InvalidJsonObject);
        }
    }
    let member = |name: &str| {
        let text = fields
            .get(name)
            .ok_or(Error::MissingMember)?
            .as_str()
            .ok_or(Error::InvalidMemberType)?;
        if text.is_empty() {
            return Err(Error::MissingMember);
        }
        if text.len() > MAX_JWK_THUMBPRINT_MEMBER_BYTES {
            return Err(Error::MemberTooLarge);
        }
        Ok(text)
    };
    match member("kty")? {
        "EC" => Ok(Members::Ec {
            crv: member("crv")?,
            x: member("x")?,
            y: member("y")?,
        }),
        "OKP" => Ok(Members::Okp {
            crv: member("crv")?,
            x: member("x")?,
        }),
        "RSA" => Ok(Members::Rsa {
            e: member("e")?,
            n: member("n")?,
        }),
        "oct" => Ok(Members::Oct { k: member("k")? }),
        "AKP" => Ok(Members::Akp {
            alg: member("alg")?,
            public_key: member("pub")?,
        }),
        _ => Err(Error::UnsupportedKeyType),
    }
}

fn jwk_thumbprint_impl(jwk: &LegacyJsonValue) -> OauthResult<String> {
    let digest = thumbprint_members(jwk)
        .and_then(|members| reallyme_jose::jwk::thumbprint_sha256(&members))
        .map_err(|error| {
            OauthError::with_upstream(
                Reason::InvalidDpopProof,
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                    error.reason(),
                    Reason::InvalidDpopProof.into(),
                ),
            )
        })?;
    Ok(bytes_to_base64url(digest.as_slice()))
}

include!("generated/dpop_providers_api.rs");

fn hash_ascii(value: &[u8]) -> String {
    bytes_to_base64url(digest_sha2_256(value).as_bytes())
}
