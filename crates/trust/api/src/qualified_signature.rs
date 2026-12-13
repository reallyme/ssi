// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Qualified JAdES validation under independently configured relying-party policy.

use codec_base64url::base64url_to_bytes;
use envelopes_x509::{
    parse_cert_der, screen_chain_policy_only_no_path_validation, DistinguishedNameRequirement,
    X509Certificate, MAX_X509_CERTIFICATE_DER_BYTES,
};
use identity_revocation_core::StatusChecker;
use identity_trust_openssl::timestamp::timestamp_request_matches_sha256;
use iri_string::types::UriStr;
use reallyme_crypto::{operations::constant_time::equal, sha2::digest as sha256};
use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    ElectronicSignatureKind, QualifiedJadesPolicyHeader, QualifiedJadesValidationPolicy,
    ValidateQualifiedJadesSignature, ValidatedQualifiedJadesSignature,
};
use reallyme_ssi_proto::GuardedBytes;
use reallyme_trust_core::{evaluate_trust_decision, TrustConfig};
use reallyme_trust_jades::{
    authenticate_compact_jades, AuthenticatedJades, JadesAuthenticationInput, JadesError,
    JadesPolicy, JadesSignatureAlgorithm, JoseJadesVerifier,
};
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::authorize::authorize_signing_with_qscd;
use crate::evaluate::{core_context_for_authorization, policy_for_authorization};
use crate::{
    verify_archived_qualified_timestamp, AuthenticatedTrustedList, AuthorizationPurpose,
    OpenSslSignatureVerifier, QualifiedTimestampArchiveError, TimestampResponseError,
    TrustApiError,
};

const MAX_POLICY_IDENTIFIER_BYTES: usize = 2_048;
const SHA256_BYTES: usize = 32;
const ETSI_SHA256: &str = "sha-256";

/// Trusted policy and certificate sources for qualified signature validation.
pub struct QualifiedJadesTrust<'a> {
    /// Policy selected independently of the signature and bound to its protected header.
    pub policy: &'a QualifiedJadesValidationPolicy,
    /// Configured roots for the signer path.
    pub signer_trust_anchors: &'a [X509Certificate],
    /// Authenticated certificate-status source covering the signer path at proof time.
    pub signer_status: &'a dyn StatusChecker,
    /// Historical trusted list authorizing the signer and its qualified creation device.
    pub signer_list: &'a dyn AuthenticatedTrustedList,
    /// Configured roots for rechecking the signature timestamp.
    pub timestamp_trust_anchors: &'a [GuardedBytes],
    /// Historical trusted list authorizing the timestamp service.
    pub timestamp_list: &'a dyn AuthenticatedTrustedList,
    /// Trusted observation time, after the signature proof of existence.
    pub observed_at: OffsetDateTime,
}

/// Failure to establish qualification under the selected JAdES profile.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QualifiedJadesValidationError {
    /// Missing or invalid policy, declared signature type or certificate input.
    #[error("invalid qualified JAdES validation input")]
    Input,
    /// The signing certificate could not be admitted.
    #[error("invalid qualified JAdES signing certificate")]
    Certificate,
    /// The compact signature, signing certificate or header was not authenticated.
    #[error(transparent)]
    Jades(#[from] JadesError),
    /// The expected document did not match the authenticated attached payload.
    #[error("qualified JAdES document mismatch")]
    Document,
    /// The authenticated policy identifier or digest differs from the pinned policy.
    #[error("qualified JAdES signature policy mismatch")]
    Policy,
    /// The signed timestamp or archive did not authenticate.
    #[error(transparent)]
    TimestampArchive(#[from] QualifiedTimestampArchiveError),
    /// The original query could not be interpreted under the exact imprint policy.
    #[error(transparent)]
    TimestampRequest(#[from] TimestampResponseError),
    /// The timestamp is outside the trusted window or bound to a different signature.
    #[error("qualified JAdES timestamp binding mismatch")]
    TimestampBinding,
    /// The certificate is not authorized under the configured purpose and trusted list.
    #[error(transparent)]
    Authorization(#[from] TrustApiError),
}

type Error = QualifiedJadesValidationError;

/// Validate a compact JAdES electronic signature or seal as qualified under
/// the selected policy and a qualified timestamp over the signature value.
///
/// Checks the exact attached document, protected signature policy, certificate
/// path and status, purpose-scoped qualified service and qualified creation
/// device. Uses the independent timestamp as proof of existence.
pub fn validate_qualified_jades_signature(
    request: &ValidateQualifiedJadesSignature,
    trust: &QualifiedJadesTrust<'_>,
) -> Result<ValidatedQualifiedJadesSignature, Error> {
    let (kind, purpose) = match trust.policy.kind.as_known() {
        Some(ElectronicSignatureKind::Signature) => (
            ElectronicSignatureKind::Signature,
            AuthorizationPurpose::QesSigner,
        ),
        Some(ElectronicSignatureKind::Seal) => (
            ElectronicSignatureKind::Seal,
            AuthorizationPurpose::QsealSigner,
        ),
        _ => return Err(Error::Input),
    };
    if request.expected_document_sha256.len() != SHA256_BYTES
        || trust.signer_trust_anchors.len() > reallyme_trust_core::MAX_TRUST_ROOTS
        || request.signer_certificate_der.len() > MAX_X509_CERTIFICATE_DER_BYTES
    {
        return Err(Error::Input);
    }
    let compact =
        core::str::from_utf8(request.compact_jades.as_slice()).map_err(|_| Error::Input)?;
    let archived_time = request
        .signature_timestamp
        .as_option()
        .ok_or(Error::Input)?;
    let timestamp = verify_archived_qualified_timestamp(
        archived_time,
        trust.timestamp_trust_anchors,
        trust.timestamp_list,
    )?;
    let proof_at = OffsetDateTime::from_unix_timestamp(timestamp.generated_at_unix_seconds)
        .and_then(|time| time.replace_nanosecond(timestamp.generated_at_nanos))
        .map_err(|_| Error::TimestampBinding)?;
    if proof_at > trust.observed_at {
        return Err(Error::TimestampBinding);
    }

    let certificate = parse_cert_der(request.signer_certificate_der.as_slice())
        .map_err(|_| Error::Certificate)?;
    let jades_policy = JadesPolicy {
        allowed_signature_algorithms: vec![JadesSignatureAlgorithm::Es256],
        maximum_future_skew_seconds: 0,
    };
    let jades = authenticate_compact_jades(
        JadesAuthenticationInput {
            compact,
            expected_signing_certificate: &certificate,
            evaluation_time: proof_at,
            policy: &jades_policy,
        },
        &JoseJadesVerifier,
    )?;
    let document_digest = sha256(jades.payload());
    if !equal(
        document_digest.as_bytes(),
        request.expected_document_sha256.as_slice(),
    ) {
        return Err(Error::Document);
    }
    check_policy(&jades, trust.policy)?;

    let exact_query = archived_time
        .validation_data
        .as_option()
        .and_then(|data| data.signed_timestamp.as_option())
        .ok_or(Error::TimestampBinding)?;
    let signature_digest = jades.encoded_signature_sha256();
    if jades.claimed_signing_time().value > proof_at
        || !timestamp_request_matches_sha256(exact_query.request_der.as_slice(), signature_digest)?
    {
        return Err(Error::TimestampBinding);
    }

    let config = TrustConfig {
        trust_roots: trust.signer_trust_anchors.to_vec(),
        now: proof_at,
        policy: policy_for_authorization(Some(purpose))?,
        evaluation: core_context_for_authorization(purpose)?,
        link_policy: reallyme_trust_core::ChainLinkPolicy::default(),
        direct_trust: Vec::new(),
    };
    let decision = evaluate_trust_decision(
        jades.presented_certificates(),
        &config,
        &OpenSslSignatureVerifier,
        Some(trust.signer_status),
    )
    .map_err(|_| Error::Authorization(TrustApiError::NotTrusted))?;
    authorize_signing_with_qscd(&decision, trust.signer_list, purpose)?;
    let chain = decision
        .chain()
        .ok_or(Error::Authorization(TrustApiError::NotTrusted))?;
    if kind == ElectronicSignatureKind::Seal {
        // Require the certified identity of the legal person independently
        // of the certificate's qualified seal policy and QC type assertions.
        let mut seal_policy = policy_for_authorization(Some(purpose))?;
        seal_policy.leaf_subject_name_requirement = DistinguishedNameRequirement::LegalPerson;
        screen_chain_policy_only_no_path_validation(chain, proof_at, &seal_policy)
            .map_err(|_| Error::Certificate)?;
    }
    let signer_path = chain
        .certs
        .iter()
        .map(|certificate| sha256(&certificate.der).as_bytes().to_vec().into())
        .collect::<Vec<GuardedBytes>>();

    Ok(ValidatedQualifiedJadesSignature::default()
        .with_kind(kind)
        .with_document_sha256(document_digest.as_bytes().to_vec())
        .with_signer_certificate_sha256(
            sha256(request.signer_certificate_der.as_slice())
                .as_bytes()
                .to_vec(),
        )
        .with_proof_of_existence_unix_seconds(proof_at.unix_timestamp())
        .with_proof_of_existence_nanos(proof_at.nanosecond())
        .with_signer_path_sha256(signer_path)
        .with_signature_sha256(signature_digest.to_vec()))
}

fn check_policy(
    jades: &AuthenticatedJades,
    configured: &QualifiedJadesValidationPolicy,
) -> Result<(), Error> {
    let expected_id = configured.policy_id.as_ref();
    if expected_id.len() > MAX_POLICY_IDENTIFIER_BYTES
        || UriStr::new(expected_id).is_err()
        || configured.policy_document_sha256.len() != SHA256_BYTES
    {
        return Err(Error::Input);
    }
    let header: QualifiedJadesPolicyHeader =
        serde_json::from_slice(jades.protected_header_json()).map_err(|_| Error::Policy)?;
    let signed = header.signature_policy.as_option().ok_or(Error::Policy)?;
    if signed.id.as_ref() != expected_id || signed.digest_algorithm.as_ref() != ETSI_SHA256 {
        return Err(Error::Policy);
    }
    let digest = Zeroizing::new(
        base64url_to_bytes(signed.digest_value.as_ref()).map_err(|_| Error::Policy)?,
    );
    if !equal(
        digest.as_slice(),
        configured.policy_document_sha256.as_slice(),
    ) {
        return Err(Error::Policy);
    }
    Ok(())
}

/// Request, authorize, execute and retain qualified signing operations.
#[path = "qualified_signature/workflow.rs"]
pub mod workflow;
