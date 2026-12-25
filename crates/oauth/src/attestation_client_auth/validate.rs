// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validation of attestation-based client authentication envelopes.

use reallyme_crypto::operations::constant_time::equal as constant_time_equal;
use reallyme_crypto::sha2::digest as digest_sha2_256;
use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyClientAttestationHeader as ClientAttestationHeader,
    LegacyClientAttestationTemporalClaims as ClientAttestationTemporalClaims,
};

use super::{
    AttestationClientAuthentication, AttestationClientAuthenticationValidationContext,
    AttestationClientAuthenticationVerifier, AttestationPopClaims, AttestationPopHeader,
    ClientAttestationPurpose, VerifiedAttestationClientAuthentication, VerifiedClientAttestation,
    MAX_ATTESTATION_FUTURE_IAT_SKEW_SECONDS, SHA_256_BYTES,
};
use crate::error::{OauthError, OauthResult, Reason};
use crate::jwt::{decode_compact_jwt, verify_compact_jwt, CompactJwt};
use crate::validation::{validate_asymmetric_jose_alg, validate_issuer_identifier, validate_token};

include!("generated/validate_methods_api.rs");

fn validate_attestation_client_authentication_impl(
    authentication: &AttestationClientAuthentication,
    context: &AttestationClientAuthenticationValidationContext,
    verifier: &dyn AttestationClientAuthenticationVerifier,
) -> OauthResult<VerifiedAttestationClientAuthentication> {
    authentication.validate()?;
    context.validate()?;
    let client_attestation = CompactJwt::new(authentication.client_attestation.clone())?;
    let pop = CompactJwt::new(authentication.client_attestation_pop.clone())?;
    validate_client_attestation_envelope(
        &client_attestation,
        context.current_time,
        ClientAttestationPurpose::OAuthClientAuthentication,
    )?;
    let trust_evidence = verifier.verify_client_attestation(&client_attestation)?;
    let mut verified_attestation =
        VerifiedClientAttestation::bind(&client_attestation, trust_evidence)?;
    if !constant_time_equal(
        verified_attestation
            .attested_client_key()
            .client_id()
            .as_bytes(),
        context.expected_client_id.as_bytes(),
    ) {
        return Err(OauthError::new(Reason::AttestationClientIdMismatch));
    }
    verified_attestation.validate_trust_evidence_freshness(
        context.current_time,
        context.max_trust_evidence_age_seconds,
    )?;
    use reallyme_ssi_proto::generated::legacy_oauth::{
        LegacyAttestationPopClaims, LegacyAttestationPopHeader,
    };
    let claims = verify_compact_jwt(
        &pop,
        false,
        |header: LegacyAttestationPopHeader,
         claims: LegacyAttestationPopClaims,
         input,
         signature| {
            let header = AttestationPopHeader::from(&header);
            let claims = AttestationPopClaims::from(&claims);
            validate_attestation_pop_claims(&header, &claims, context)?;
            if !verified_attestation
                .attested_client_key()
                .permits_algorithm(&header.alg)
            {
                return Err(OauthError::new(Reason::AttestationKeyBindingFailed));
            }
            verifier
                .verify_pop_signature(&verified_attestation, &header, input, signature)
                .map_err(|_| OauthError::new(Reason::AttestationKeyBindingFailed))?;
            Ok(claims)
        },
    )?;
    if let Some(status) = verified_attestation.client_instance_status() {
        if status.expires_at() <= context.current_time {
            return Err(OauthError::new(Reason::InvalidClientAttestation));
        }
        verifier.verify_client_instance_status(
            &verified_attestation,
            status,
            context.current_time,
        )?;
    }
    verifier
        .check_replay(&verified_attestation, &claims.jti, claims.iat)
        .map_err(|_| OauthError::new(Reason::AttestationReplay))?;
    let pop_jti_sha256 = sha256(claims.jti.as_bytes());
    Ok(VerifiedAttestationClientAuthentication::new(
        claims,
        verified_attestation,
        pop_jti_sha256,
    ))
}

pub(super) fn validate_client_attestation_envelope(
    client_attestation: &CompactJwt,
    current_time: i64,
    purpose: ClientAttestationPurpose,
) -> OauthResult<()> {
    let (header, claims, signature): (
        ClientAttestationHeader,
        ClientAttestationTemporalClaims,
        Vec<u8>,
    ) = decode_compact_jwt(client_attestation)
        .map_err(|_| OauthError::new(Reason::InvalidClientAttestation))?;
    drop(zeroize::Zeroizing::new(signature));
    let latest_permitted_iat = current_time
        .checked_add(MAX_ATTESTATION_FUTURE_IAT_SKEW_SECONDS)
        .ok_or_else(|| OauthError::new(Reason::InvalidClientAttestation))?;
    // Status maintenance authenticates an already issued reference that can
    // outlive JWT expiry. Its separate signed deadline is checked after trust.
    let minimum_exclusive_exp = match purpose {
        ClientAttestationPurpose::OAuthClientAuthentication => current_time,
        ClientAttestationPurpose::StatusMaintenance => 0,
    };
    if header.typ.as_ref() != "oauth-client-attestation+jwt"
        || claims.exp <= minimum_exclusive_exp
        // This layer does not implement critical extensions or RFC 7797
        // unencoded payloads. Ordinary JOSE metadata remains available to the
        // injected trust verifier, but these processing directives must fail
        // before any verifier can interpret the signing input differently.
        || header.crit.is_set()
        || header.b64.is_some()
        || claims
            .iat
            .is_some_and(|issued_at| issued_at <= 0 || issued_at > latest_permitted_iat)
        || header
            .kid
            .as_deref()
            .is_some_and(|key_id| validate_token(key_id).is_err())
    {
        return Err(OauthError::new(Reason::InvalidClientAttestation));
    }
    validate_asymmetric_jose_alg(&header.alg)
        .map_err(|_| OauthError::new(Reason::InvalidClientAttestation))
}

fn sha256(value: &[u8]) -> [u8; SHA_256_BYTES] {
    *digest_sha2_256(value).as_bytes()
}

fn validate_attestation_pop_claims(
    header: &AttestationPopHeader,
    claims: &AttestationPopClaims,
    context: &AttestationClientAuthenticationValidationContext,
) -> OauthResult<()> {
    validate_issuer_identifier(&context.expected_audience)?;
    if header.typ != "oauth-client-attestation-pop+jwt" {
        return Err(OauthError::new(Reason::InvalidClientAttestation));
    }
    validate_asymmetric_jose_alg(&header.alg)
        .map_err(|_| OauthError::new(Reason::InvalidClientAttestation))?;
    claims.validate()?;
    if claims.aud != context.expected_audience {
        return Err(OauthError::new(Reason::InvalidClientAttestation));
    }
    if let Some(challenge) = context.expected_challenge.as_deref() {
        if claims
            .challenge
            .as_deref()
            .is_none_or(|received| !constant_time_equal(received.as_bytes(), challenge.as_bytes()))
        {
            return Err(OauthError::new(Reason::InvalidClientAttestation));
        }
    }
    if claims.iat < context.earliest_iat || claims.iat > context.latest_iat {
        return Err(OauthError::new(Reason::InvalidClientAttestation));
    }
    Ok(())
}
