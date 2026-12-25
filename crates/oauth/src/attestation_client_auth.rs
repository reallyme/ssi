// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Attestation-based client authentication draft support.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{OauthError, OauthResult, Reason};
use crate::jwt::{sign_compact_jwt, CompactJwt, JwtSigner};
use crate::sensitive::zeroize_option;
use crate::validation::{
    validate_asymmetric_jose_alg, validate_compact_jwt, validate_issuer_identifier, validate_token,
};

pub use crate::attestation_trust_receipt::{
    VerifiedAttestationClientAuthentication, VerifiedClientAttestation,
    WalletAttestationTrustEvidence,
};
pub use crate::bind_attested_client_key::AttestedClientKey;

mod authenticate_status_reference;
mod validate;

pub use authenticate_status_reference::{
    authenticate_wallet_attestation_status_reference,
    AuthenticatedWalletAttestationStatusReference, WalletAttestationStatusVerifier,
};
pub use validate::validate_attestation_client_authentication;

enum ClientAttestationPurpose {
    OAuthClientAuthentication,
    StatusMaintenance,
}

pub(crate) const SHA_256_BYTES: usize = 32;

include!("generated/attestation_client_auth_symbols_api.rs");
const MAX_ATTESTATION_FUTURE_IAT_SKEW_SECONDS: i64 = 60;

include!("generated/attestation_client_auth_models_api.rs");

impl fmt::Debug for AttestationClientAuthentication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttestationClientAuthentication([REDACTED])")
    }
}

impl Zeroize for AttestationClientAuthentication {
    fn zeroize(&mut self) {
        self.client_attestation.zeroize();
        self.client_attestation_pop.zeroize();
    }
}

impl Drop for AttestationClientAuthentication {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AttestationClientAuthentication {}

include!("generated/attestation_client_auth_methods_api.rs");

impl AttestationClientAuthentication {
    fn new_impl(client_attestation: String, client_attestation_pop: String) -> OauthResult<Self> {
        let value = Self {
            client_attestation,
            client_attestation_pop,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate_impl(&self) -> OauthResult<()> {
        validate_compact_jwt(&self.client_attestation)?;
        validate_compact_jwt(&self.client_attestation_pop)
    }

    fn headers_impl(&self) -> OauthResult<[(&'static str, &str); 2]> {
        self.validate()?;
        Ok([
            (
                OAUTH_CLIENT_ATTESTATION_HEADER,
                self.client_attestation.as_str(),
            ),
            (
                OAUTH_CLIENT_ATTESTATION_POP_HEADER,
                self.client_attestation_pop.as_str(),
            ),
        ])
    }
}

include!("generated/attestation_client_auth_result_api.rs");

impl fmt::Debug for AttestationPopHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttestationPopHeader([REDACTED])")
    }
}

impl Zeroize for AttestationPopHeader {
    fn zeroize(&mut self) {
        self.typ.zeroize();
        self.alg.zeroize();
    }
}

impl Drop for AttestationPopHeader {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AttestationPopHeader {}

impl fmt::Debug for AttestationPopClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttestationPopClaims([REDACTED])")
    }
}

impl Zeroize for AttestationPopClaims {
    fn zeroize(&mut self) {
        self.aud.zeroize();
        self.jti.zeroize();
        zeroize_option(&mut self.challenge);
    }
}

impl Drop for AttestationPopClaims {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AttestationPopClaims {}

impl AttestationPopClaims {
    fn validate_impl(&self) -> OauthResult<()> {
        validate_issuer_identifier(&self.aud)?;
        validate_token(&self.jti)?;
        if self.iat <= 0 {
            return Err(OauthError::new(Reason::InvalidClientAttestation));
        }
        if let Some(challenge) = &self.challenge {
            validate_token(challenge)?;
        }
        Ok(())
    }
}

impl fmt::Debug for AttestationClientAuthenticationValidationContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttestationClientAuthenticationValidationContext([REDACTED])")
    }
}

impl Zeroize for AttestationClientAuthenticationValidationContext {
    fn zeroize(&mut self) {
        self.expected_audience.zeroize();
        self.expected_client_id.zeroize();
        zeroize_option(&mut self.expected_challenge);
    }
}

impl Drop for AttestationClientAuthenticationValidationContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AttestationClientAuthenticationValidationContext {}

impl AttestationClientAuthenticationValidationContext {
    fn validate_impl(&self) -> OauthResult<()> {
        validate_issuer_identifier(&self.expected_audience)?;
        validate_token(&self.expected_client_id)?;
        if let Some(challenge) = &self.expected_challenge {
            validate_token(challenge)?;
        }
        if self.earliest_iat <= 0
            || self.latest_iat < self.earliest_iat
            || self.current_time < self.earliest_iat
            || self.current_time > self.latest_iat
            || self.max_trust_evidence_age_seconds <= 0
            || self.max_trust_evidence_age_seconds > MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS
        {
            return Err(OauthError::new(Reason::InvalidClientAttestation));
        }
        let latest_permitted_iat = self
            .current_time
            .checked_add(MAX_ATTESTATION_FUTURE_IAT_SKEW_SECONDS)
            .ok_or_else(|| OauthError::new(Reason::InvalidClientAttestation))?;
        if self.latest_iat > latest_permitted_iat {
            return Err(OauthError::new(Reason::InvalidClientAttestation));
        }
        Ok(())
    }
}

include!("generated/attestation_client_auth_providers_api.rs");

include!("generated/attestation_client_auth_api.rs");

impl fmt::Debug for AttestationPopRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttestationPopRequest([REDACTED])")
    }
}

impl Zeroize for AttestationPopRequest {
    fn zeroize(&mut self) {
        self.audience.zeroize();
        self.jti.zeroize();
        zeroize_option(&mut self.challenge);
    }
}

impl Drop for AttestationPopRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AttestationPopRequest {}

impl AttestationPopRequest {
    fn sign_impl(&self, signer: &dyn JwtSigner) -> OauthResult<CompactJwt> {
        self.sign_with_issuer(None, signer)
    }

    fn sign_for_draft07_impl(
        &self,
        client_id: &str,
        signer: &dyn JwtSigner,
    ) -> OauthResult<CompactJwt> {
        validate_token(client_id).map_err(|_| OauthError::new(Reason::InvalidClientAttestation))?;
        self.sign_with_issuer(Some(client_id), signer)
    }

    fn sign_with_issuer(
        &self,
        issuer: Option<&str>,
        signer: &dyn JwtSigner,
    ) -> OauthResult<CompactJwt> {
        let header = AttestationPopHeader {
            typ: "oauth-client-attestation-pop+jwt".to_owned(),
            alg: signer.algorithm().to_owned(),
        };
        validate_asymmetric_jose_alg(&header.alg)
            .map_err(|_| OauthError::new(Reason::InvalidClientAttestation))?;
        let claims = AttestationPopClaims {
            aud: self.audience.clone(),
            jti: self.jti.clone(),
            iat: self.iat,
            challenge: self.challenge.clone(),
        };
        claims.validate()?;
        let mut profile =
            reallyme_ssi_proto::generated::legacy_oauth::LegacyAttestationProfileClaims::default()
                .with_aud(claims.aud.clone())
                .with_jti(claims.jti.clone())
                .with_iat(claims.iat);
        profile.iss = issuer.map(|value| value.to_owned().into());
        profile.challenge = claims.challenge.clone().map(Into::into);
        sign_compact_jwt(
            &reallyme_ssi_proto::generated::legacy_oauth::LegacyAttestationPopHeader::from(&header),
            &profile,
            signer,
        )
    }
}
