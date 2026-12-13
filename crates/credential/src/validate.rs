// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::signature::{bind_public_key_issuer, signature_length_matches};
use crate::{
    credential_envelope_hash, CredentialEnvelope, CredentialError, CredentialInvalidReason,
    CredentialKind, CredentialSubjectIdentifier, HolderBinding, IssuerIdentifier,
    X509SubjectReference, MAX_CREDENTIAL_COUNTRY_BYTES, MAX_CREDENTIAL_TEXT_BYTES,
    MAX_PUBLIC_KEY_BYTES, MAX_STATUS_LIST_URL_BYTES,
};
use iri_string::types::UriStr;
use reallyme_credential_audit::screen_qeaa_metadata;
use reallyme_credential_claims::{
    validate_claims_commitment, validate_public_key_ref as validate_claims_public_key_ref,
    validate_public_key_representation, verify_subject_private_bundle, PublicKeyRef, Signature,
    SubjectPrivateBundle,
};
use reallyme_trust_x509::{
    validate_certificate_der, validate_x509_name_der, MAX_X509_SERIAL_BYTES,
};
use std::collections::BTreeSet;

/// Validate a public credential envelope without resolving network trust data.
pub fn validate_credential_envelope(envelope: &CredentialEnvelope) -> Result<(), CredentialError> {
    validate_credential_unsigned_envelope(envelope)?;
    validate_signature(&envelope.issuer_signature)?;
    bind_public_key_issuer(
        &envelope.issuer_identifier,
        &envelope.issuer_signature.verification_key,
    )
}

/// Validate the unsigned portion of a public credential envelope.
///
/// This is the validation needed before deriving the canonical issuer signing
/// payload. The issuer signature is excluded from that payload, so issuance
/// code must be able to derive it before the signature bytes exist.
pub fn validate_credential_unsigned_envelope(
    envelope: &CredentialEnvelope,
) -> Result<(), CredentialError> {
    validate_text(
        envelope.profile_id.as_str(),
        MAX_CREDENTIAL_TEXT_BYTES,
        CredentialInvalidReason::InvalidProfileId,
    )?;
    validate_issuer_identifier(&envelope.issuer_identifier)?;
    validate_text(
        envelope.issuer_country.as_str(),
        MAX_CREDENTIAL_COUNTRY_BYTES,
        CredentialInvalidReason::InvalidIssuerCountry,
    )?;
    if envelope.valid_from < 0 || envelope.valid_until <= envelope.valid_from {
        return Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidValidityWindow,
        ));
    }

    validate_text(
        envelope.status.status_list_url.as_str(),
        MAX_STATUS_LIST_URL_BYTES,
        CredentialInvalidReason::InvalidStatusListUrl,
    )?;
    if i64::try_from(envelope.status.status_list_index).is_err() {
        return Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidStatusListIndex,
        ));
    }
    if let Some(identifier) = envelope.subject.credential_subject_identifier.as_ref() {
        validate_subject_identifier(identifier)?;
    }
    validate_holder_binding(&envelope.subject.holder_binding)?;
    validate_claims_commitment(&envelope.claims_commitment).map_err(CredentialError::Claims)?;
    if envelope.profile_id != envelope.claims_commitment.claimset_id {
        return Err(CredentialError::InvalidInput(
            CredentialInvalidReason::ProfileClaimsetMismatch,
        ));
    }

    match (envelope.kind, envelope.qeaa_compliance.as_ref()) {
        (CredentialKind::Qeaa, Some(qeaa)) => screen_qeaa_metadata(
            qeaa,
            u64::try_from(envelope.valid_from).map_err(|_| {
                CredentialError::InvalidInput(CredentialInvalidReason::InvalidValidityWindow)
            })?,
        )
        .map_err(|_| CredentialError::Qeaa),
        (CredentialKind::Qeaa, None) => Err(CredentialError::InvalidInput(
            CredentialInvalidReason::MissingQeaaCompliance,
        )),
        (_, Some(_)) => Err(CredentialError::InvalidInput(
            CredentialInvalidReason::UnexpectedQeaaCompliance,
        )),
        (_, None) => Ok(()),
    }
}

/// Validate the public envelope together with the holder-private claim openings.
pub fn validate_credential_with_bundle(
    envelope: &CredentialEnvelope,
    bundle: &SubjectPrivateBundle,
) -> Result<(), CredentialError> {
    validate_credential_envelope(envelope)?;
    verify_subject_private_bundle(&envelope.claims_commitment, bundle)
        .map_err(CredentialError::Claims)?;
    let envelope_hash = credential_envelope_hash(envelope)?;
    let expected_holder_key = match &envelope.subject.holder_binding {
        HolderBinding::CryptographicKey(key) => Some(key),
        HolderBinding::ClaimsBased(_) | HolderBinding::BearerWithoutBinding => None,
    };
    if bundle.envelope_hash.as_slice() != envelope_hash
        || bundle.holder_key.as_ref() != expected_holder_key
        || bundle.issuer_signature != envelope.issuer_signature
    {
        return Err(CredentialError::InvalidInput(
            CredentialInvalidReason::PrivateBundleEnvelopeMismatch,
        ));
    }
    Ok(())
}

pub(crate) fn validate_public_key_ref(key: &PublicKeyRef) -> Result<(), CredentialError> {
    validate_claims_public_key_ref(key)
        .map_err(|_| CredentialError::InvalidInput(CredentialInvalidReason::InvalidPublicKeyRef))
}

pub(crate) fn validate_signature(signature: &Signature) -> Result<(), CredentialError> {
    if !signature_length_matches(signature.verification_key.alg, signature.raw_rs.len())
        || validate_public_key_ref(&signature.verification_key).is_err()
    {
        return Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidIssuerSignature,
        ));
    }
    Ok(())
}

/// Validate an issuer identifier using the credential envelope's syntax rules.
///
/// Resolution, certificate trust, and proof of key possession are separate
/// verification operations.
///
/// # Errors
///
/// Returns [`CredentialInvalidReason::InvalidIssuerId`] for an invalid
/// identifier syntax or key or certificate representation.
pub fn validate_issuer_identifier(identifier: &IssuerIdentifier) -> Result<(), CredentialError> {
    let valid = match identifier {
        IssuerIdentifier::Did(value) => valid_did_identifier(value),
        IssuerIdentifier::FederationEntityId(value) => valid_federation_entity_identifier(value),
        IssuerIdentifier::OpaqueIdentifier(value) => valid_reference_text(value),
        IssuerIdentifier::Uri(value) => valid_uri_identifier(value),
        IssuerIdentifier::X509Subject(value) => valid_certificate_identifier(value),
        IssuerIdentifier::PublicKey(value) => valid_public_key_identifier(value),
    };
    valid.then_some(()).ok_or(CredentialError::InvalidInput(
        CredentialInvalidReason::InvalidIssuerId,
    ))
}

/// Validate a present subject identifier using the credential envelope's syntax rules.
///
/// Resolution, certificate trust, and proof of key possession are separate
/// verification operations.
///
/// # Errors
///
/// Returns [`CredentialInvalidReason::InvalidSubjectId`] for an invalid
/// identifier syntax or key or certificate representation.
pub fn validate_subject_identifier(
    identifier: &CredentialSubjectIdentifier,
) -> Result<(), CredentialError> {
    let valid = match identifier {
        CredentialSubjectIdentifier::Did(value) => valid_did_identifier(value),
        CredentialSubjectIdentifier::FederationEntityId(value) => {
            valid_federation_entity_identifier(value)
        }
        CredentialSubjectIdentifier::OpaqueIdentifier(value) => valid_reference_text(value),
        CredentialSubjectIdentifier::Uri(value) => valid_uri_identifier(value),
        CredentialSubjectIdentifier::X509Subject(value) => valid_certificate_identifier(value),
        CredentialSubjectIdentifier::PublicKey(value) => valid_public_key_identifier(value),
    };
    valid.then_some(()).ok_or(CredentialError::InvalidInput(
        CredentialInvalidReason::InvalidSubjectId,
    ))
}

fn valid_certificate_identifier(value: &X509SubjectReference) -> bool {
    match value {
        X509SubjectReference::CertificateSha256(_) => true,
        X509SubjectReference::IssuerAndSerial {
            issuer_name_der,
            serial_number,
        } => {
            valid_x509_name(issuer_name_der)
                && !serial_number.is_empty()
                && serial_number.len() <= MAX_X509_SERIAL_BYTES
                && serial_number.first().is_some_and(|first| *first != 0)
        }
        X509SubjectReference::ValidatedCertificateDer(value) => valid_x509_certificate(value),
    }
}

fn valid_public_key_identifier(value: &crate::PublicKeyIdentity) -> bool {
    !matches!(
        value.alg,
        reallyme_credential_claims::CredentialAlgorithm::Unspecified
    ) && validate_public_key_representation(value.alg, &value.public_key).is_ok()
}

fn valid_reference_text(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_CREDENTIAL_TEXT_BYTES
        && !value.chars().any(char::is_control)
}

fn valid_uri_identifier(value: &str) -> bool {
    // Identity comparisons use the signed text, so validate the borrowed URI
    // without normalizing the scheme, escapes, or identifier components.
    valid_reference_text(value) && UriStr::new(value).is_ok()
}

fn valid_federation_entity_identifier(value: &str) -> bool {
    if !valid_reference_text(value) {
        return false;
    }
    let Ok(uri) = UriStr::new(value) else {
        return false;
    };
    // Federation identifiers are compared as signed strings. Inspect the
    // HTTPS URL components without rewriting the port, path or escapes.
    uri.scheme_str().eq_ignore_ascii_case("https")
        && uri.query_str().is_none()
        && uri.fragment_str().is_none()
        && uri.authority_components().is_some_and(|authority| {
            !authority.host().is_empty()
                && authority.userinfo().is_none()
                && authority
                    .port()
                    .is_none_or(|port| port.parse::<core::num::NonZeroU16>().is_ok())
        })
}

fn valid_did_identifier(value: &str) -> bool {
    if !valid_reference_text(value) {
        return false;
    }
    let Ok(uri) = UriStr::new(value) else {
        return false;
    };
    if uri.scheme_str() != "did" || uri.authority_str().is_some() {
        return false;
    }
    let Some((method, identifier)) = uri
        .path_str()
        .split('/')
        .next()
        .and_then(|base| base.split_once(':'))
    else {
        return false;
    };
    // URI validation covers percent triplets and the optional URL components.
    // DID Core separately constrains the method and the base identifier.
    !method.is_empty()
        && method
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && !identifier.is_empty()
        && !identifier.ends_with(':')
        && identifier.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'%')
        })
}

fn valid_x509_name(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_BYTES {
        return false;
    }
    validate_x509_name_der(value)
}

fn valid_x509_certificate(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_BYTES {
        return false;
    }
    validate_certificate_der(value)
}

fn validate_holder_binding(binding: &HolderBinding) -> Result<(), CredentialError> {
    match binding {
        HolderBinding::CryptographicKey(key) => validate_public_key_ref(key),
        HolderBinding::ClaimsBased(claim_ids) => {
            if claim_ids.is_empty() || claim_ids.len() > 256 {
                return Err(CredentialError::InvalidInput(
                    CredentialInvalidReason::InvalidSubjectId,
                ));
            }
            let mut seen = BTreeSet::new();
            for claim_id in claim_ids {
                if claim_id.trim().is_empty()
                    || claim_id.len() > MAX_CREDENTIAL_TEXT_BYTES
                    || !seen.insert(claim_id.as_str())
                {
                    return Err(CredentialError::InvalidInput(
                        CredentialInvalidReason::InvalidSubjectId,
                    ));
                }
            }
            Ok(())
        }
        HolderBinding::BearerWithoutBinding => Ok(()),
    }
}

fn validate_text(
    value: &str,
    limit: usize,
    reason: CredentialInvalidReason,
) -> Result<(), CredentialError> {
    if value.trim().is_empty() || value.len() > limit {
        Err(CredentialError::InvalidInput(reason))
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[path = "validate_identifier_tests.rs"]
mod identifier_tests;
