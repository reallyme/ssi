// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    validate_credential_envelope, verify_credential_issuer_signature, CredentialEnvelope,
    CredentialError, CredentialInvalidReason, CredentialIssuerVerifier, CredentialStatus,
    CredentialStatusReason, CredentialValidityReason, PartyReference,
};
use reallyme_credential_status::{
    verify_status, CredentialStatusError, CredentialStatusInvalidReason, StatusList,
    StatusListVerifier,
};
use reallyme_crypto::sha2::digest as sha2_256_digest;
use reallyme_revocation::{
    CompositeRevocationPolicy, CompositeStatusChecker, OcspStatusChecker, StatusCheckError,
    StatusChecker, X509Certificate,
};
use reallyme_trust_x509::parse_cert_der;

#[cfg(kani)]
#[path = "verify/status_binding_proof_tests.rs"]
mod status_binding_proof_tests;

/// Status-list verifier that exposes the exact signer identity used for the
/// successful signature check.
///
/// Returning the authenticated identity closes the gap for X.509 and raw-key
/// credential issuers, whose identity cannot be safely inferred from the
/// status list's free-form `issuer` string.
pub trait CredentialStatusListVerifier: StatusListVerifier {
    /// Identity authenticated by this verifier's status-list signature check.
    fn verified_signer(&self) -> crate::PartyReference;
}

/// Inputs for complete local credential verification.
pub struct CredentialVerificationInput<'a> {
    /// Credential envelope to verify.
    pub envelope: &'a CredentialEnvelope,

    /// Issuer signature verifier with already-resolved issuer key material.
    pub issuer_verifier: &'a dyn CredentialIssuerVerifier,

    /// Status list referenced by the credential envelope.
    pub status_list: &'a StatusList,

    /// Status-list signature verifier with already-resolved status-list issuer key material.
    pub status_verifier: &'a dyn CredentialStatusListVerifier,

    /// Verification time as Unix seconds.
    pub now_unix: u64,
}

/// Inputs for complete credential verification through a composed revocation policy.
pub struct CredentialRevocationVerificationInput<'a> {
    /// Credential envelope to verify.
    pub envelope: &'a CredentialEnvelope,

    /// Issuer signature verifier with already-resolved issuer key material.
    pub issuer_verifier: &'a dyn CredentialIssuerVerifier,

    /// Already-composed revocation checker.
    pub status_checker: &'a dyn StatusChecker,

    /// Status list referenced by the credential envelope.
    pub status_list: &'a StatusList,

    /// Authenticated verifier for the credential's status-list signature.
    pub status_verifier: &'a dyn CredentialStatusListVerifier,

    /// Certificate or trust context required by the configured checker.
    pub certificate: &'a X509Certificate,

    /// Verification time as Unix seconds.
    pub now_unix: u64,
}

/// Inputs for credential verification with a status-list source inside a revocation policy.
pub struct CredentialStatusListPolicyInput<'a> {
    /// Credential envelope to verify.
    pub envelope: &'a CredentialEnvelope,

    /// Issuer signature verifier with already-resolved issuer key material.
    pub issuer_verifier: &'a dyn CredentialIssuerVerifier,

    /// Composite revocation evaluation policy.
    pub policy: CompositeRevocationPolicy,

    /// Optional OCSP checker participating in the composite policy.
    pub ocsp_checker: Option<&'a dyn OcspStatusChecker>,

    /// Optional CRL checker participating in the composite policy.
    pub crl_checker: Option<&'a dyn StatusChecker>,

    /// Status list referenced by the credential envelope.
    pub status_list: &'a StatusList,

    /// Status-list signature verifier with already-resolved status-list issuer key material.
    pub status_verifier: &'a dyn CredentialStatusListVerifier,

    /// Certificate or trust context required by the configured checker.
    pub certificate: &'a X509Certificate,
}

/// Inputs for status-only verification with a status-list source inside a revocation policy.
pub struct CredentialStatusListPolicyStatusInput<'a> {
    /// Credential envelope whose status pointer is being checked.
    pub envelope: &'a CredentialEnvelope,

    /// Composite revocation evaluation policy.
    pub policy: CompositeRevocationPolicy,

    /// Optional OCSP checker participating in the composite policy.
    pub ocsp_checker: Option<&'a dyn OcspStatusChecker>,

    /// Optional CRL checker participating in the composite policy.
    pub crl_checker: Option<&'a dyn StatusChecker>,

    /// Status list referenced by the credential envelope.
    pub status_list: &'a StatusList,

    /// Status-list signature verifier with already-resolved status-list issuer key material.
    pub status_verifier: &'a dyn CredentialStatusListVerifier,

    /// Certificate or trust context required by the configured checker.
    pub certificate: &'a X509Certificate,
}

/// Verify issuer signature and status-list evidence for one credential.
///
/// The credential's own validity window is enforced against `now_unix` after
/// the issuer signature verifies, so the checked timestamps are authenticated.
pub fn verify_credential(input: &CredentialVerificationInput<'_>) -> Result<(), CredentialError> {
    verify_credential_issuer_signature(input.envelope, input.issuer_verifier)?;
    verify_credential_validity_window(input.envelope, input.now_unix)?;
    verify_credential_status(
        input.envelope,
        input.status_list,
        input.now_unix,
        input.status_verifier,
    )
}

/// Verify issuer signature and composed revocation evidence for one credential.
///
/// The credential's own validity window is enforced against `now_unix` after
/// the issuer signature verifies.
pub fn verify_credential_with_revocation(
    input: &CredentialRevocationVerificationInput<'_>,
) -> Result<(), CredentialError> {
    verify_credential_issuer_signature(input.envelope, input.issuer_verifier)?;
    verify_credential_validity_window(input.envelope, input.now_unix)?;
    verify_credential_revocation_status(
        input.envelope,
        input.status_checker,
        input.certificate,
        input.now_unix,
        input.status_list,
        input.status_verifier,
    )
}

/// Verify issuer signature and a status-list source inside a composite revocation policy.
///
/// The credential's own validity window is enforced against the policy's
/// `now_unix` after the issuer signature verifies.
pub fn verify_credential_with_statuslist_policy(
    input: &CredentialStatusListPolicyInput<'_>,
) -> Result<(), CredentialError> {
    verify_credential_issuer_signature(input.envelope, input.issuer_verifier)?;
    verify_credential_validity_window(input.envelope, input.policy.now_unix)?;
    verify_credential_status_with_policy(&CredentialStatusListPolicyStatusInput {
        envelope: input.envelope,
        policy: input.policy.clone(),
        ocsp_checker: input.ocsp_checker,
        crl_checker: input.crl_checker,
        status_list: input.status_list,
        status_verifier: input.status_verifier,
        certificate: input.certificate,
    })
}

/// Verify the credential's status pointer against a supplied signed status list.
pub fn verify_credential_status(
    envelope: &CredentialEnvelope,
    status_list: &StatusList,
    now_unix: u64,
    verifier: &dyn CredentialStatusListVerifier,
) -> Result<(), CredentialError> {
    validate_credential_envelope(envelope)?;
    verify_bound_status_list(
        &envelope.issuer_reference,
        &envelope.status,
        status_list,
        |index| verify_status(status_list, index, now_unix, verifier).map_err(map_status_error),
        || verifier.verified_signer(),
    )
}

fn verify_bound_status_list(
    issuer: &PartyReference,
    status: &CredentialStatus,
    status_list: &StatusList,
    verify: impl FnOnce(u64) -> Result<(), CredentialError>,
    verified_signer: impl FnOnce() -> PartyReference,
) -> Result<(), CredentialError> {
    validate_status_pointer(issuer, status, status_list)?;
    verify(status.status_list_index)?;
    // Resolve the authenticated identity only after verification. A provider
    // may retain the signer identity from a previous successful operation.
    if &verified_signer() != issuer {
        return Err(CredentialError::Status(
            CredentialStatusReason::StatusPointerMismatch,
        ));
    }
    Ok(())
}

/// Verify both credential status and issuer-certificate revocation state.
///
/// These subjects are intentionally checked independently: a clean OCSP or
/// CRL result for the issuer certificate can never mask a revoked credential.
pub fn verify_credential_revocation_status(
    envelope: &CredentialEnvelope,
    checker: &dyn StatusChecker,
    certificate: &X509Certificate,
    now_unix: u64,
    status_list: &StatusList,
    status_verifier: &dyn CredentialStatusListVerifier,
) -> Result<(), CredentialError> {
    verify_credential_status(envelope, status_list, now_unix, status_verifier)?;
    validate_certificate_binding(envelope, certificate)?;
    checker
        .check(certificate, now_unix)
        .map_err(map_revocation_status_error)
}

/// Bind certificate revocation evidence to the issuer identity authenticated
/// by the credential. Revocation state for an unrelated certificate is never
/// evidence about this credential.
fn validate_certificate_binding(
    envelope: &CredentialEnvelope,
    certificate: &X509Certificate,
) -> Result<(), CredentialError> {
    let matches = match &envelope.issuer_reference {
        crate::PartyReference::X509Subject(crate::X509SubjectReference::CertificateSha256(
            expected,
        )) => sha2_256_digest(&certificate.der).as_bytes() == expected,
        crate::PartyReference::X509Subject(crate::X509SubjectReference::IssuerAndSerial {
            issuer_name_der,
            serial_number,
        }) => {
            let parsed = parse_cert_der(&certificate.der).map_err(|source| {
                CredentialError::from_component(
                    source,
                    CredentialError::Status(CredentialStatusReason::InvalidEvidence),
                )
            })?;
            parsed.issuer_der == *issuer_name_der && parsed.serial == *serial_number
        }
        crate::PartyReference::X509Subject(
            crate::X509SubjectReference::ValidatedCertificateDer(expected),
        ) => certificate.der == *expected,
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(CredentialError::Status(
            CredentialStatusReason::InvalidEvidence,
        ))
    }
}

/// Verify a credential status-list source through the shared revocation policy engine.
pub fn verify_credential_status_with_policy(
    input: &CredentialStatusListPolicyStatusInput<'_>,
) -> Result<(), CredentialError> {
    validate_credential_envelope(input.envelope)?;
    if !input.policy.prefer_statuslist {
        return Err(CredentialError::Status(
            CredentialStatusReason::InvalidEvidence,
        ));
    }
    // Credential status is a separate subject from certificate revocation.
    // It is therefore always evaluated and cannot be masked by a clean OCSP
    // or CRL result for an unrelated certificate.
    verify_credential_status(
        input.envelope,
        input.status_list,
        input.policy.now_unix,
        input.status_verifier,
    )?;

    if !input.policy.prefer_ocsp && !input.policy.prefer_crl {
        return Ok(());
    }
    validate_certificate_binding(input.envelope, input.certificate)?;
    let checker = CompositeStatusChecker {
        policy: input.policy.clone(),
        ocsp: input.ocsp_checker,
        crl: input.crl_checker,
    };
    checker
        .check(input.certificate, checker.policy.now_unix)
        .map_err(map_revocation_status_error)
}

/// Reject a credential outside its inclusive-start, exclusive-end validity window.
fn verify_credential_validity_window(
    envelope: &CredentialEnvelope,
    now_unix: u64,
) -> Result<(), CredentialError> {
    let valid_from = u64::try_from(envelope.valid_from).map_err(|_| {
        CredentialError::InvalidInput(CredentialInvalidReason::InvalidValidityWindow)
    })?;
    let valid_until = u64::try_from(envelope.valid_until).map_err(|_| {
        CredentialError::InvalidInput(CredentialInvalidReason::InvalidValidityWindow)
    })?;
    if valid_until <= valid_from {
        return Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidValidityWindow,
        ));
    }
    if now_unix < valid_from {
        return Err(CredentialError::Validity(
            CredentialValidityReason::NotYetValid,
        ));
    }
    if now_unix >= valid_until {
        return Err(CredentialError::Validity(CredentialValidityReason::Expired));
    }
    Ok(())
}

fn validate_status_pointer(
    issuer: &PartyReference,
    status: &CredentialStatus,
    status_list: &StatusList,
) -> Result<(), CredentialError> {
    let textual_issuer_matches = match issuer {
        crate::PartyReference::Did(value)
        | crate::PartyReference::Uri(value)
        | crate::PartyReference::FederationEntityId(value)
        | crate::PartyReference::OpaqueIdentifier(value) => status_list.issuer == *value,
        crate::PartyReference::X509Subject(_) | crate::PartyReference::PublicKey(_) => true,
        crate::PartyReference::Absent => false,
    };
    if !textual_issuer_matches
        || status_list.purpose != status.purpose
        || status_list.list_id != Some(status.status_list_id)
    {
        return Err(CredentialError::Status(
            CredentialStatusReason::StatusPointerMismatch,
        ));
    }
    Ok(())
}

fn map_revocation_status_error(error: StatusCheckError) -> CredentialError {
    match error {
        StatusCheckError::Revoked => CredentialError::Status(CredentialStatusReason::Revoked),
        StatusCheckError::Suspended => CredentialError::Status(CredentialStatusReason::Suspended),
        StatusCheckError::Expired => CredentialError::Status(CredentialStatusReason::Expired),
        StatusCheckError::NotYetValid => {
            CredentialError::Status(CredentialStatusReason::NotYetValid)
        }
        StatusCheckError::InvalidSignature => {
            CredentialError::Status(CredentialStatusReason::InvalidSignature)
        }
        StatusCheckError::InvalidIndex => {
            CredentialError::Status(CredentialStatusReason::StatusPointerMismatch)
        }
        StatusCheckError::InvalidList => {
            CredentialError::Status(CredentialStatusReason::InvalidEvidence)
        }
        StatusCheckError::Unavailable => {
            CredentialError::Status(CredentialStatusReason::Unavailable)
        }
        StatusCheckError::Unknown | StatusCheckError::Unsupported => {
            CredentialError::Status(CredentialStatusReason::Unavailable)
        }
        _ => CredentialError::Status(CredentialStatusReason::InvalidEvidence),
    }
}

fn map_status_error(error: CredentialStatusError) -> CredentialError {
    match error {
        CredentialStatusError::Revoked => CredentialError::Status(CredentialStatusReason::Revoked),
        CredentialStatusError::Suspended => {
            CredentialError::Status(CredentialStatusReason::Suspended)
        }
        CredentialStatusError::Expired => CredentialError::Status(CredentialStatusReason::Expired),
        CredentialStatusError::NotYetValid => {
            CredentialError::Status(CredentialStatusReason::NotYetValid)
        }
        CredentialStatusError::InvalidSignature => {
            CredentialError::Status(CredentialStatusReason::InvalidSignature)
        }
        CredentialStatusError::InvalidInput(reason) => match reason {
            CredentialStatusInvalidReason::InvalidIndex => {
                CredentialError::Status(CredentialStatusReason::StatusPointerMismatch)
            }
            CredentialStatusInvalidReason::InvalidSignatureMetadata => {
                CredentialError::Status(CredentialStatusReason::InvalidSignature)
            }
            CredentialStatusInvalidReason::EmptyIssuer
            | CredentialStatusInvalidReason::InvalidLength
            | CredentialStatusInvalidReason::TooLarge
            | CredentialStatusInvalidReason::InvalidEncodedList
            | CredentialStatusInvalidReason::InvalidTimeWindow
            | CredentialStatusInvalidReason::UnsupportedPurpose
            | CredentialStatusInvalidReason::PayloadEncoding => {
                CredentialError::Status(CredentialStatusReason::InvalidEvidence)
            }
            _ => CredentialError::Status(CredentialStatusReason::InvalidEvidence),
        },
        _ => CredentialError::Status(CredentialStatusReason::InvalidEvidence),
    }
}
