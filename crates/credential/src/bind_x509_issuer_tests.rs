// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_credential_claims::{
    ClaimsCommitment, CommitmentLimits, CredentialAlgorithm, DomainTags, KeyAssurance,
    KeyReference, PublicKeyRef, PublicKeyRepresentation, RawPublicKeySerialization, Signature,
};
use reallyme_credential_status::StatusPurpose;
use reallyme_crypto::sha2::digest as sha2_256_digest;
use reallyme_trust_x509::parse_cert_der;
#[cfg(any(feature = "native", feature = "wasm"))]
use reallyme_trust_x509::parse_subject_public_key_info_der;

use super::bind_x509_issuer_key;
use crate::{
    AssuranceLevel, CredentialEnvelope, CredentialError, CredentialInvalidReason, CredentialKind,
    CredentialStatus, CredentialSubject, CredentialSubjectIdentifier, HolderBinding,
    IssuerIdentifier, X509SubjectReference,
};

// Keep the public certificate fixtures in this crate so its packaged tests are self-contained.
const LEAF: &[u8] = include_bytes!("../tests/fixtures/x509-issuer/p256.der");
const OTHER: &[u8] = include_bytes!("../tests/fixtures/x509-issuer/p256-alternate.der");

fn spki(certificate: &[u8]) -> Vec<u8> {
    parse_cert_der(certificate)
        .expect("fixture certificate")
        .spki_der
        .clone()
}

fn issuer_key(certificate: &[u8], path: Vec<Vec<u8>>) -> PublicKeyRef {
    PublicKeyRef {
        alg: CredentialAlgorithm::P256,
        reference: KeyReference::X509Certificate(certificate.to_vec()),
        public_key: PublicKeyRepresentation::SubjectPublicKeyInfoDer(spki(certificate)),
        assurance: KeyAssurance::X509Chain(path),
    }
}

fn envelope(
    issuer_identifier: IssuerIdentifier,
    verification_key: PublicKeyRef,
) -> CredentialEnvelope {
    CredentialEnvelope {
        kind: CredentialKind::Generic,
        profile_id: "example.membership.v1".to_owned(),
        assurance: AssuranceLevel::Substantial,
        issuer_identifier,
        issuer_country: "EU".to_owned(),
        valid_from: 1_750_000_000,
        valid_until: 1_760_000_000,
        status: CredentialStatus {
            status_list_url: "https://issuer.example/status/1".to_owned(),
            status_list_id: [4; 32],
            status_list_index: 7,
            purpose: StatusPurpose::Revocation,
        },
        subject: CredentialSubject {
            credential_subject_identifier: Some(CredentialSubjectIdentifier::OpaqueIdentifier(
                "subject-1".to_owned(),
            )),
            holder_binding: HolderBinding::CryptographicKey(PublicKeyRef {
                alg: CredentialAlgorithm::Ed25519,
                reference: KeyReference::DirectPublicKey,
                public_key: PublicKeyRepresentation::Raw {
                    serialization: RawPublicKeySerialization::FixedWidth,
                    bytes: vec![1; 32],
                },
                assurance: KeyAssurance::None,
            }),
        },
        claims_commitment: ClaimsCommitment {
            merkle_root: vec![1; 32],
            claimset_id: "example.membership.v1".to_owned(),
            hash_alg: "sha-256".to_owned(),
            value_encoding: "JCS-UTF8".to_owned(),
            domain_tags: DomainTags {
                clm: "CLM".to_owned(),
                leaf: "LEAF".to_owned(),
                node: "NODE".to_owned(),
            },
            limits: CommitmentLimits {
                max_value_len: 128,
                salt_len: 16,
            },
        },
        qeaa_compliance: None,
        issuer_signature: Signature {
            verification_key,
            raw_rs: vec![8; 64],
        },
    }
}

fn certificate_digest(certificate: &[u8]) -> IssuerIdentifier {
    let mut digest = [0; 32];
    digest.copy_from_slice(sha2_256_digest(certificate).as_bytes());
    IssuerIdentifier::X509Subject(X509SubjectReference::CertificateSha256(digest))
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn binds_the_leaf_certificate_key_for_every_x509_issuer_identifier() {
    let parsed = parse_cert_der(LEAF).expect("fixture certificate");
    let expected_key = parse_subject_public_key_info_der(&parsed.spki_der)
        .expect("fixture key")
        .public_key;
    for reference in [
        certificate_digest(LEAF),
        IssuerIdentifier::X509Subject(X509SubjectReference::IssuerAndSerial {
            issuer_name_der: parsed.issuer_der.clone(),
            serial_number: parsed.serial.clone(),
        }),
        IssuerIdentifier::X509Subject(X509SubjectReference::ValidatedCertificateDer(LEAF.to_vec())),
    ] {
        let bound =
            bind_x509_issuer_key(&envelope(reference, issuer_key(LEAF, vec![LEAF.to_vec()])))
                .expect("consistent X.509 issuer");
        assert_eq!(bound.certification_path, vec![LEAF.to_vec()]);
        assert_eq!(bound.public_key.as_slice(), expected_key.as_slice());
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn rejects_a_key_that_is_not_referenced_by_certificate() {
    let mut key = issuer_key(LEAF, vec![LEAF.to_vec()]);
    key.reference = KeyReference::DirectPublicKey;
    assert!(matches!(
        bind_x509_issuer_key(&envelope(certificate_digest(LEAF), key)),
        Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidPublicKeyRef
        ))
    ));
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn rejects_a_path_that_does_not_start_with_the_leaf() {
    assert!(matches!(
        bind_x509_issuer_key(&envelope(
            certificate_digest(LEAF),
            issuer_key(LEAF, vec![OTHER.to_vec(), LEAF.to_vec()])
        )),
        Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidPublicKeyRef
        ))
    ));
    for assurance in [KeyAssurance::None, KeyAssurance::X509Chain(Vec::new())] {
        let mut key = issuer_key(LEAF, vec![LEAF.to_vec()]);
        key.assurance = assurance;
        assert!(bind_x509_issuer_key(&envelope(certificate_digest(LEAF), key)).is_err());
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn rejects_a_certificate_for_a_different_issuer() {
    for reference in [
        certificate_digest(OTHER),
        IssuerIdentifier::X509Subject(X509SubjectReference::ValidatedCertificateDer(
            OTHER.to_vec(),
        )),
        IssuerIdentifier::Did("did:web:issuer.example".to_owned()),
    ] {
        assert!(matches!(
            bind_x509_issuer_key(&envelope(reference, issuer_key(LEAF, vec![LEAF.to_vec()]))),
            Err(CredentialError::Signature(
                crate::CredentialSignatureReason::VerificationMethodMismatch
            ))
        ));
    }
}

#[test]
fn rejects_key_bytes_that_differ_from_the_certificate() {
    let mut key = issuer_key(LEAF, vec![LEAF.to_vec()]);
    key.public_key = PublicKeyRepresentation::SubjectPublicKeyInfoDer(spki(OTHER));
    let mismatched = envelope(certificate_digest(LEAF), key);
    // Envelope validation owns this rule; binding must not accept what it rejects.
    assert!(crate::validate_credential_envelope(&mismatched).is_err());
    assert!(bind_x509_issuer_key(&mismatched).is_err());
}

fn validate(
    envelope: CredentialEnvelope,
    trust: crate::X509IssuerTrust,
) -> crate::CredentialValidationResult {
    crate::validate_x509_issued_credential_command(
        envelope,
        None,
        trust,
        crate::CredentialVerificationContext {
            now_unix: 1_755_000_000,
            audience: None,
            nonce: None,
        },
        crate::CredentialValidationPolicy::default(),
        Vec::new(),
    )
}

fn check(
    result: &crate::CredentialValidationResult,
    name: crate::CredentialCheckName,
) -> &crate::CredentialCheckResult {
    result
        .checks
        .iter()
        .find(|check| check.name == name)
        .expect("reported check")
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn an_untrusted_issuer_path_denies_the_credential() {
    let result = validate(
        envelope(
            certificate_digest(LEAF),
            issuer_key(LEAF, vec![LEAF.to_vec()]),
        ),
        crate::X509IssuerTrust::Untrusted,
    );
    assert_eq!(result.decision, crate::CredentialDecision::Deny);
    assert!(!result.valid);
    for name in [
        crate::CredentialCheckName::CertificateChain,
        crate::CredentialCheckName::TrustChain,
    ] {
        let reported = check(&result, name);
        assert_eq!(reported.outcome, crate::CredentialCheckOutcome::Fail);
        assert_eq!(reported.code, crate::CredentialCheckCode::UntrustedIssuer);
        assert!(reported.mandatory);
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn a_trusted_path_does_not_mask_an_invalid_signature() {
    let result = validate(
        envelope(
            certificate_digest(LEAF),
            issuer_key(LEAF, vec![LEAF.to_vec()]),
        ),
        crate::X509IssuerTrust::Trusted,
    );
    assert_eq!(
        check(&result, crate::CredentialCheckName::CertificateChain).outcome,
        crate::CredentialCheckOutcome::Pass
    );
    assert_eq!(
        check(&result, crate::CredentialCheckName::Signature).outcome,
        crate::CredentialCheckOutcome::Fail
    );
    assert_eq!(result.decision, crate::CredentialDecision::Deny);
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn x509_issuer_assurance_requires_both_the_bound_leaf_and_path_validation() {
    let identifier = certificate_digest(LEAF);
    let trusted = validate(
        envelope(identifier.clone(), issuer_key(LEAF, vec![LEAF.to_vec()])),
        crate::X509IssuerTrust::Trusted,
    );
    assert_eq!(
        check(&trusted, crate::CredentialCheckName::CertificateChain).outcome,
        crate::CredentialCheckOutcome::Pass
    );

    for assurance in [
        KeyAssurance::None,
        KeyAssurance::KeyAttestation(LEAF.to_vec()),
        KeyAssurance::HardwareAttestation(LEAF.to_vec()),
    ] {
        let mut key = issuer_key(LEAF, vec![LEAF.to_vec()]);
        // Even exact certificate bytes are opaque in an attestation field.
        // The X.509 path check requires the distinct chain evidence kind.
        key.assurance = assurance;
        let result = validate(
            envelope(identifier.clone(), key),
            crate::X509IssuerTrust::Trusted,
        );
        assert_eq!(result.decision, crate::CredentialDecision::Deny);
        let chain = check(&result, crate::CredentialCheckName::CertificateChain);
        assert_eq!(chain.outcome, crate::CredentialCheckOutcome::Fail);
        assert_eq!(chain.code, crate::CredentialCheckCode::InvalidCredential);
    }

    let untrusted = validate(
        envelope(identifier, issuer_key(LEAF, vec![LEAF.to_vec()])),
        crate::X509IssuerTrust::Untrusted,
    );
    assert_eq!(untrusted.decision, crate::CredentialDecision::Deny);
    let chain = check(&untrusted, crate::CredentialCheckName::CertificateChain);
    assert_eq!(chain.outcome, crate::CredentialCheckOutcome::Fail);
    assert_eq!(chain.code, crate::CredentialCheckCode::UntrustedIssuer);
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn an_unbound_issuer_key_fails_the_certificate_chain_even_when_trusted() {
    let result = validate(
        envelope(
            certificate_digest(OTHER),
            issuer_key(LEAF, vec![LEAF.to_vec()]),
        ),
        crate::X509IssuerTrust::Trusted,
    );
    let reported = check(&result, crate::CredentialCheckName::CertificateChain);
    assert_eq!(reported.outcome, crate::CredentialCheckOutcome::Fail);
    assert_eq!(reported.code, crate::CredentialCheckCode::InvalidSignature);
    assert_eq!(result.decision, crate::CredentialDecision::Deny);
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn indeterminate_trust_never_allows() {
    let result = validate(
        envelope(
            certificate_digest(LEAF),
            issuer_key(LEAF, vec![LEAF.to_vec()]),
        ),
        crate::X509IssuerTrust::Indeterminate,
    );
    assert_eq!(
        check(&result, crate::CredentialCheckName::CertificateChain).outcome,
        crate::CredentialCheckOutcome::Indeterminate
    );
    assert_ne!(result.decision, crate::CredentialDecision::Allow);
}

// Without a provider the P-256 point cannot be validated. An external trust
// decision must never substitute for that check, even for a matching leaf.
#[cfg(not(any(feature = "native", feature = "wasm")))]
#[test]
fn trusted_path_cannot_bypass_unavailable_p256_validation() {
    let credential = envelope(
        certificate_digest(LEAF),
        issuer_key(LEAF, vec![LEAF.to_vec()]),
    );
    assert!(matches!(
        bind_x509_issuer_key(&credential),
        Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidIssuerSignature
        ))
    ));
    let result = validate(credential, crate::X509IssuerTrust::Trusted);
    assert!(!result.valid);
    assert_eq!(result.decision, crate::CredentialDecision::Deny);
    let reported = check(&result, crate::CredentialCheckName::CertificateChain);
    assert_eq!(reported.outcome, crate::CredentialCheckOutcome::Fail);
    assert_eq!(reported.code, crate::CredentialCheckCode::InvalidCredential);
}
