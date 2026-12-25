// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proof-only WRPRC authentication without issuer or certification-path trust.

use reallyme_trust_jades::{
    authenticate_compact_jades, JadesAuthenticationInput, JadesError, JadesErrorReason,
    JoseJadesVerifier,
};
use time::OffsetDateTime;

use super::parse::parse_registration_certificate_claims;
use super::{
    parse_registration_certificate, ParsedRegistrationCertificate, RegistrationCertificateFormat,
    RegistrationCertificateProof, MAX_REPRESENTATION_BYTES, MAX_SIGNER_CERTIFICATE_BYTES,
};
use crate::json::MAX_JSON_BYTES;
use crate::{RegistrationError, RegistrationErrorReason};

include!("generated/proof_symbols_api.rs");

mod cbor;
mod cose;
mod cwt;
mod jades_profile;

/// Tolerated forward clock skew between the WRPRC issuer and the evaluator
/// when judging a signed `iat`, in seconds. Expiry is enforced without skew.
const WRPRC_CLOCK_SKEW_SECONDS: u64 = 60;

include!("generated/proof_models_api.rs");

include!("generated/proof_result_api.rs");

include!("generated/proof_operations_api.rs");

fn authenticate_wrprc_jades_impl(
    input: RegistrationCertificateJadesAuthenticationInput<'_>,
) -> Result<RegistrationCertificateProof, RegistrationError> {
    validate_representation_and_certificate(
        input.compact_jws,
        input.expected_signer_certificate_der,
    )?;
    let compact = core::str::from_utf8(input.compact_jws).map_err(|_error| {
        RegistrationError::from_reason(RegistrationErrorReason::InvalidCompactJws)
    })?;
    let certificate = reallyme_trust_x509::parse_cert_der(input.expected_signer_certificate_der)
        .map_err(|_error| {
            RegistrationError::from_reason(RegistrationErrorReason::InvalidCertificate)
        })?;
    jades_profile::validate_wrprc_jades_header(compact)?;
    let authenticated = authenticate_compact_jades(
        JadesAuthenticationInput {
            compact,
            expected_signing_certificate: &certificate,
            evaluation_time: input.evaluation_time,
            policy: input.policy,
        },
        &JoseJadesVerifier,
    )
    .map_err(map_jades_error)?;
    validate_authenticated_payload(authenticated.payload())?;
    let parsed = parse_registration_certificate(authenticated.payload())?;
    validate_validity_period(&parsed, input.evaluation_time)?;
    let presented_certificate_chain_der = authenticated
        .presented_certificates()
        .iter()
        .map(|certificate| certificate.der.clone())
        .collect();
    RegistrationCertificateProof::from_verified(
        RegistrationCertificateFormat::JadesJwt,
        input.compact_jws,
        parsed,
        input.expected_signer_certificate_der,
        presented_certificate_chain_der,
    )
}

fn authenticate_presented_wrprc_jades_impl(
    compact_jws: &[u8],
    evaluation_time: OffsetDateTime,
    policy: &RegistrationCertificateJadesPolicy,
) -> Result<RegistrationCertificateProof, RegistrationError> {
    let compact = core::str::from_utf8(compact_jws)
        .map_err(|_| RegistrationError::from_reason(RegistrationErrorReason::InvalidCompactJws))?;
    let signer = jades_profile::presented_signer_certificate(compact)?;
    authenticate_wrprc_jades(RegistrationCertificateJadesAuthenticationInput {
        compact_jws,
        expected_signer_certificate_der: &signer,
        evaluation_time,
        policy,
    })
}

fn authenticate_wrprc_cose_sign1_impl(
    input: RegistrationCertificateCoseAuthenticationInput<'_>,
) -> Result<RegistrationCertificateProof, RegistrationError> {
    validate_representation_and_certificate(
        input.cose_sign1,
        input.expected_signer_certificate_der,
    )?;
    validate_algorithm_allowlist(input.allowed_algorithms)?;
    let authenticated = cose::authenticate_attached_cose_sign1(
        input.cose_sign1,
        input.expected_signer_certificate_der,
        input.allowed_algorithms,
    )?;
    validate_authenticated_payload(authenticated.payload)?;
    // ETSI TS 119 475 `rc-wrp+cwt` payloads are RFC 8392 CWT claims sets:
    // a CBOR map, never JSON.
    let claims = cwt::decode_cwt_claims(authenticated.payload)?;
    let parsed = parse_registration_certificate_claims(&claims, authenticated.payload)?;
    validate_validity_period(&parsed, input.evaluation_time)?;
    let presented_certificate_chain_der = authenticated
        .presented_certificate_chain_der
        .iter()
        .map(|certificate| certificate.to_vec())
        .collect();
    RegistrationCertificateProof::from_verified(
        RegistrationCertificateFormat::CoseCwt,
        input.cose_sign1,
        parsed,
        input.expected_signer_certificate_der,
        presented_certificate_chain_der,
    )
}

fn authenticate_presented_wrprc_cose_sign1_impl(
    cose_sign1: &[u8],
    evaluation_time: OffsetDateTime,
    allowed_algorithms: &[RegistrationCertificateCoseAlgorithm],
) -> Result<RegistrationCertificateProof, RegistrationError> {
    let signer = cose::presented_signer_certificate(cose_sign1)?;
    authenticate_wrprc_cose_sign1(RegistrationCertificateCoseAuthenticationInput {
        cose_sign1,
        expected_signer_certificate_der: &signer,
        evaluation_time,
        allowed_algorithms,
    })
}

fn validate_representation_and_certificate(
    representation: &[u8],
    certificate_der: &[u8],
) -> Result<(), RegistrationError> {
    if representation.is_empty() || representation.len() > MAX_REPRESENTATION_BYTES {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InputTooLarge,
        ));
    }
    if certificate_der.is_empty() || certificate_der.len() > MAX_SIGNER_CERTIFICATE_BYTES {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::MissingSignerCertificate,
        ));
    }
    Ok(())
}

fn validate_algorithm_allowlist(
    algorithms: &[RegistrationCertificateCoseAlgorithm],
) -> Result<(), RegistrationError> {
    const MAX_ALGORITHMS: usize = 2;
    if algorithms.is_empty()
        || algorithms.len() > MAX_ALGORITHMS
        || algorithms.iter().enumerate().any(|(index, algorithm)| {
            algorithms
                .get(..index)
                .is_none_or(|preceding| preceding.contains(algorithm))
        })
    {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::UnsupportedProfile,
        ));
    }
    Ok(())
}

/// Enforces `iat <= now + skew` and `now < exp` at the trusted evaluation time.
fn validate_validity_period(
    parsed: &ParsedRegistrationCertificate,
    evaluation_time: OffsetDateTime,
) -> Result<(), RegistrationError> {
    let now = u64::try_from(evaluation_time.unix_timestamp()).map_err(|_error| {
        RegistrationError::from_reason(RegistrationErrorReason::OutsideValidityPeriod)
    })?;
    let latest_issue = now.checked_add(WRPRC_CLOCK_SKEW_SECONDS).ok_or_else(|| {
        RegistrationError::from_reason(RegistrationErrorReason::OutsideValidityPeriod)
    })?;
    if parsed.issued_at() > latest_issue || now >= parsed.expires_at() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::OutsideValidityPeriod,
        ));
    }
    Ok(())
}

fn validate_authenticated_payload(payload: &[u8]) -> Result<(), RegistrationError> {
    if payload.is_empty() || payload.len() > MAX_JSON_BYTES {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InputTooLarge,
        ));
    }
    Ok(())
}

fn map_jades_error(error: JadesError) -> RegistrationError {
    use reallyme_ssi_proto::upstream_failure::StackErrorSource;
    let reason = match error.reason() {
        JadesErrorReason::InvalidCompactSerialization
        | JadesErrorReason::InvalidProtectedHeader => RegistrationErrorReason::InvalidCompactJws,
        JadesErrorReason::UnsupportedSignatureAlgorithm
        | JadesErrorReason::UnsupportedDigestAlgorithm => {
            RegistrationErrorReason::UnsupportedProfile
        }
        JadesErrorReason::InvalidSignature => RegistrationErrorReason::SignatureVerificationFailed,
        JadesErrorReason::MissingClaimedSigningTime
        | JadesErrorReason::InvalidClaimedSigningTime => RegistrationErrorReason::InvalidField,
        JadesErrorReason::SigningTimeOutsidePolicy => {
            RegistrationErrorReason::InvalidValidityInterval
        }
        JadesErrorReason::MissingSigningCertificateReference
        | JadesErrorReason::InvalidCertificateReference
        | JadesErrorReason::SigningCertificateMismatch => {
            RegistrationErrorReason::AuthenticationReceiptMismatch
        }
        JadesErrorReason::InvalidSigningCertificate => RegistrationErrorReason::InvalidCertificate,
        JadesErrorReason::CertificatePathRejected
        | JadesErrorReason::CertificatePathIndeterminate => {
            RegistrationErrorReason::AuthenticationReceiptMismatch
        }
        JadesErrorReason::ResourceLimit => RegistrationErrorReason::ResourceLimitExceeded,
        // A future JAdES policy result cannot establish a supported profile.
        _ => RegistrationErrorReason::UnsupportedProfile,
    };
    match error.upstream_failure() {
        Some(failure) => RegistrationError::Component { reason, failure },
        None => RegistrationError::from_reason(reason),
    }
}
