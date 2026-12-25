// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]
//! Tests for built-in VP policy profiles.

use reallyme_vp_policy::{
    evaluate, policy_for_claimset,
    profiles::{eu_age_policy, eu_pid_policy},
    EvaluationContext, PolicyDecision, StatusContext, VpPolicyError,
};

use identity_core_primitives::Algorithm;
use identity_credential_claims_core::ClaimsRegistry;
use identity_presentation_vp_core::model::{
    CredentialReference, CredentialStatusRef, Presentation, PresentationFreshness,
    SdJwtVcPresentation, StatusPurpose as PresentationStatusPurpose, ZkCommonRootPresentation,
    ZkCredentialPresentation, ZkPersonaEvidence, ZkPersonaMode, ZkPersonaPresentation,
    ZkPresentation, ZkProof, ZkProofSuite,
};
use reallyme_credential_audit::{IdentityProofingLevel, QeaaCompliance};

use identity_credential_status_core::{
    CredentialStatusError, StatusList, StatusListAlgorithm, StatusListSignature,
    StatusListVerifier, StatusPurpose,
};

use std::collections::BTreeMap;

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

fn empty_registry(claimset_id: &str) -> ClaimsRegistry {
    ClaimsRegistry {
        claimset_id: claimset_id.into(),
        claims: BTreeMap::new(),
    }
}

fn dummy_presentation() -> Presentation {
    Presentation::Zk(Box::new(ZkPresentation::Credential(
        ZkCredentialPresentation {
            freshness: PresentationFreshness {
                challenge: [1; 32],
                audience_hash: [2; 32],
                expiry_unix: 1_800_000_000,
            },
            credential: CredentialReference {
                envelope_hash: [3; 32],
                issuer_did: "did:test:issuer".to_owned(),
                status: CredentialStatusRef {
                    status_list_url: "https://example.test/status".to_owned(),
                    status_list_id: [7; 32],
                    status_list_index: 0,
                    purpose: PresentationStatusPurpose::Revocation,
                },
            },
            disclosures: Vec::new(),
            zk_proof: ZkProof {
                circuit_id: "test-circuit".to_owned(),
                circuit_version: "1".to_owned(),
                vk_id: "test-vk".to_owned(),
                proof_bytes: vec![1],
                public_inputs: BTreeMap::new(),
                proof_suite: ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa,
                artifact_manifest_sha256: [4; 32],
            },
            qeaa: None,
        },
    )))
}

#[test]
fn zk_presentation_expiry_is_exclusive_at_trusted_now() {
    let presentation = dummy_presentation();
    let registry = empty_registry("eu.pid.v1");
    let policy = policy_for_claimset("eu.pid.v1").expect("known profile");
    let decision = evaluate(
        &policy,
        &EvaluationContext {
            presentation: &presentation,
            binding_ok: true,
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            now_unix: 1_800_000_000,
            claims_registry: &registry,
            claimset_id: "eu.pid.v1",
            status: None,
            qeaa: None,
            qeaa_audit_ok: None,
        },
    );

    assert!(matches!(
        decision,
        PolicyDecision::Reject(errors) if errors.contains(&VpPolicyError::Expired)
    ));
}

// -----------------------------------------------------------------------------
// QEAA fixtures
// -----------------------------------------------------------------------------

fn valid_qeaa() -> QeaaCompliance {
    QeaaCompliance {
        qtsp: reallyme_credential_audit::QtspInfo {
            tsp_name: "QTSP".into(),
            tsp_id: "QTSP-1".into(),
            tsp_role: reallyme_credential_audit::QtspRole::QeaaProvider,
        },
        policies: reallyme_credential_audit::QeaaPolicies {
            policy_id: "QEAA-ETSI-1.0".into(),
            standards: vec!["ETSI".into()],
        },
        issuer_credential: reallyme_credential_audit::IssuerCredential {
            kind: reallyme_credential_audit::IssuerCredentialKind::X509,
            cert_fingerprint_sha256: [0u8; 32],
            cert_chain_der: vec![vec![1, 2, 3]],
            trusted_list_ref: "EU-TL".into(),
            policy_oids: vec![],
            qcstatements_oids: vec![],
        },
        key_management: reallyme_credential_audit::KeyManagement {
            signing_key_id: "key".into(),
            protection: reallyme_credential_audit::KeyProtection::Hsm,
        },
        identity_proofing: reallyme_credential_audit::IdentityProofing {
            standard: "ETSI TS 119 461".into(),
            loip: IdentityProofingLevel::High,
            evidence_ref: "evidence".into(),
            evidence_hash: [1u8; 32],
        },
        audit: reallyme_credential_audit::AuditInfo {
            audit_standard: "ETSI".into(),
            audit_report_ref: "report".into(),
            audit_report_hash: [2u8; 32],
            period_from_unix: 1_700_000_000,
            period_to_unix: 1_750_000_000,
        },
        revocation: reallyme_credential_audit::RevocationPolicy {
            status_method: reallyme_credential_audit::StatusMethod::StatusList,
            signing_key_id: "status-key".into(),
            max_status_age_seconds: 3600,
        },
    }
}

// -----------------------------------------------------------------------------
// Status fixtures
// -----------------------------------------------------------------------------

struct AcceptAllStatusVerifier;

impl StatusListVerifier for AcceptAllStatusVerifier {
    fn verify_status_list(
        &self,
        _issuer_did: &str,
        _alg: StatusListAlgorithm,
        _message: &[u8],
        _sig: &[u8],
    ) -> Result<(), CredentialStatusError> {
        Ok(())
    }
}

impl reallyme_credential::CredentialStatusListVerifier for AcceptAllStatusVerifier {
    fn verified_signer(&self) -> reallyme_credential::IssuerIdentifier {
        reallyme_credential::IssuerIdentifier::Did("did:test:issuer".to_owned())
    }
}

struct WrongSignerStatusVerifier;

impl StatusListVerifier for WrongSignerStatusVerifier {
    fn verify_status_list(
        &self,
        _issuer_did: &str,
        _alg: StatusListAlgorithm,
        _message: &[u8],
        _sig: &[u8],
    ) -> Result<(), CredentialStatusError> {
        Ok(())
    }
}

impl reallyme_credential::CredentialStatusListVerifier for WrongSignerStatusVerifier {
    fn verified_signer(&self) -> reallyme_credential::IssuerIdentifier {
        reallyme_credential::IssuerIdentifier::Did("did:test:other".to_owned())
    }
}

// -----------------------------------------------------------------------------
// Profile tests
// -----------------------------------------------------------------------------

#[test]
fn pid_profile_requires_qeaa() {
    let policy = eu_pid_policy();

    let decision = evaluate(
        &policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix: 1_700_000_000,
            presentation: &dummy_presentation(),
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &empty_registry("eu.pid.v1"),
            claimset_id: "eu.pid.v1",
            status: None,
            qeaa: None,
            qeaa_audit_ok: None,
        },
    );

    assert!(matches!(decision, PolicyDecision::Reject(_)));
}

#[test]
fn pid_profile_accepts_valid_qeaa() {
    let policy = eu_pid_policy();
    let qeaa = valid_qeaa();

    let status_list = StatusList {
        issuer: "did:test:issuer".into(),
        purpose: StatusPurpose::Revocation,
        issued_at: 1_700_000_000,
        next_update: 1_800_000_000,
        encoded_list: vec![0u8],
        length: 1,
        list_id: Some([7; 32]),
        signature: StatusListSignature {
            alg: StatusListAlgorithm::Ed25519,
            sig_bytes: vec![1, 2, 3],
        },
    };

    let verifier = AcceptAllStatusVerifier;

    let decision = evaluate(
        &policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix: 1_700_000_000,
            presentation: &dummy_presentation(),
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &empty_registry("eu.pid.v1"),
            claimset_id: "eu.pid.v1",
            status: Some(StatusContext {
                list: &status_list,
                verifier: &verifier,
            }),
            qeaa: Some(&qeaa),
            qeaa_audit_ok: Some(&qeaa),
        },
    );

    assert_eq!(decision, PolicyDecision::Accept);
}

#[test]
fn status_evaluation_binds_to_the_presentations_authenticated_reference() {
    let policy = eu_pid_policy();
    let qeaa = valid_qeaa();
    let mut status_list = status_list_issued_at(1_700_000_000);
    status_list.list_id = Some([8; 32]);
    let verifier = AcceptAllStatusVerifier;
    let presentation = dummy_presentation();

    let decision = evaluate(
        &policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix: 1_700_000_000,
            presentation: &presentation,
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &empty_registry("eu.pid.v1"),
            claimset_id: "eu.pid.v1",
            status: Some(StatusContext {
                list: &status_list,
                verifier: &verifier,
            }),
            qeaa: Some(&qeaa),
            qeaa_audit_ok: Some(&qeaa),
        },
    );

    assert_eq!(
        decision,
        PolicyDecision::Reject(vec![VpPolicyError::StatusCheckFailed])
    );
}

#[test]
fn private_zk_profiles_cannot_borrow_a_credential_status_list() {
    let policy = eu_pid_policy();
    let qeaa = valid_qeaa();
    let status_list = status_list_issued_at(1_700_000_000);
    let verifier = AcceptAllStatusVerifier;
    let freshness = || PresentationFreshness {
        challenge: [1; 32],
        audience_hash: [2; 32],
        expiry_unix: 1_800_000_000,
    };
    let presentations = [
        Presentation::Zk(Box::new(ZkPresentation::Persona(ZkPersonaPresentation {
            freshness: freshness(),
            mode: ZkPersonaMode::Private,
            disclosures: Vec::new(),
            evidence: ZkPersonaEvidence::RequestBound {
                proof_package: vec![1],
            },
        }))),
        Presentation::Zk(Box::new(ZkPresentation::CommonRoot(
            ZkCommonRootPresentation {
                freshness: freshness(),
                mode: ZkPersonaMode::Private,
                disclosures: Vec::new(),
                proof_package: vec![1],
            },
        ))),
    ];
    for presentation in &presentations {
        let decision = evaluate(
            &policy,
            &EvaluationContext {
                binding_ok: true,
                now_unix: 1_700_000_000,
                presentation,
                issuer_algorithm: Algorithm::Ed25519,
                holder_algorithm: Algorithm::Ed25519,
                claims_registry: &empty_registry("eu.pid.v1"),
                claimset_id: "eu.pid.v1",
                status: Some(StatusContext {
                    list: &status_list,
                    verifier: &verifier,
                }),
                qeaa: Some(&qeaa),
                qeaa_audit_ok: Some(&qeaa),
            },
        );
        assert_eq!(
            decision,
            PolicyDecision::Reject(vec![VpPolicyError::StatusCheckFailed])
        );
    }
}

#[test]
fn status_evaluation_rejects_an_authenticated_signer_mismatch() {
    let policy = eu_pid_policy();
    let qeaa = valid_qeaa();
    let status_list = status_list_issued_at(1_700_000_000);
    let verifier = WrongSignerStatusVerifier;
    let presentation = dummy_presentation();

    let decision = evaluate(
        &policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix: 1_700_000_000,
            presentation: &presentation,
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &empty_registry("eu.pid.v1"),
            claimset_id: "eu.pid.v1",
            status: Some(StatusContext {
                list: &status_list,
                verifier: &verifier,
            }),
            qeaa: Some(&qeaa),
            qeaa_audit_ok: Some(&qeaa),
        },
    );

    assert_eq!(
        decision,
        PolicyDecision::Reject(vec![VpPolicyError::StatusCheckFailed])
    );
}
#[test]
fn pid_profile_rejects_low_loip() {
    let mut qeaa = valid_qeaa();
    qeaa.identity_proofing.loip = IdentityProofingLevel::Baseline;

    let policy = eu_pid_policy();

    // --- status list lives in this scope ---
    let status_list = StatusList {
        issuer: "did:test:issuer".into(),
        purpose: StatusPurpose::Revocation,
        issued_at: 1_700_000_000,
        next_update: 1_800_000_000,
        encoded_list: vec![0u8], // bit 0 = active
        length: 1,
        list_id: Some([7; 32]),
        signature: StatusListSignature {
            alg: StatusListAlgorithm::Ed25519,
            sig_bytes: vec![1, 2, 3],
        },
    };

    let verifier = AcceptAllStatusVerifier;

    let decision = evaluate(
        &policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix: 1_700_000_000,
            presentation: &dummy_presentation(),
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &empty_registry("eu.pid.v1"),
            claimset_id: "eu.pid.v1",
            status: Some(StatusContext {
                list: &status_list,
                verifier: &verifier,
            }),
            qeaa: Some(&qeaa),
            qeaa_audit_ok: Some(&qeaa),
        },
    );

    assert!(matches!(decision, PolicyDecision::Reject(_)));
}

fn status_list_issued_at(issued_at: u64) -> StatusList {
    StatusList {
        issuer: "did:test:issuer".into(),
        purpose: StatusPurpose::Revocation,
        issued_at,
        next_update: 1_800_000_000,
        encoded_list: vec![0u8],
        length: 1,
        list_id: Some([7; 32]),
        signature: StatusListSignature {
            alg: StatusListAlgorithm::Ed25519,
            sig_bytes: vec![1, 2, 3],
        },
    }
}

fn evaluate_pid_at(
    policy: &reallyme_vp_policy::VpPolicy,
    claimset_id: &str,
    status_list: &StatusList,
    now_unix: u64,
) -> PolicyDecision {
    let qeaa = valid_qeaa();
    let verifier = AcceptAllStatusVerifier;
    let presentation = dummy_presentation();
    let registry = empty_registry(claimset_id);
    evaluate(
        policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix,
            presentation: &presentation,
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &registry,
            claimset_id,
            status: Some(StatusContext {
                list: status_list,
                verifier: &verifier,
            }),
            qeaa: Some(&qeaa),
            qeaa_audit_ok: Some(&qeaa),
        },
    )
}

#[test]
fn pid_profile_rejects_status_list_older_than_max_age() {
    let policy = eu_pid_policy();
    let now = 1_700_100_000;

    // The maximum age is exclusive: a list must be strictly younger than the
    // configured bound when it is evaluated.
    let stale = status_list_issued_at(now - 86_401);
    assert_eq!(
        evaluate_pid_at(&policy, "eu.pid.v1", &stale, now),
        PolicyDecision::Reject(vec![VpPolicyError::StatusTooOld])
    );

    let boundary = status_list_issued_at(now - 86_400);
    assert_eq!(
        evaluate_pid_at(&policy, "eu.pid.v1", &boundary, now),
        PolicyDecision::Reject(vec![VpPolicyError::StatusTooOld])
    );

    let fresh = status_list_issued_at(now - 86_399);
    assert_eq!(
        evaluate_pid_at(&policy, "eu.pid.v1", &fresh, now),
        PolicyDecision::Accept
    );
}

#[test]
fn optional_status_policy_still_rejects_supplied_revocation() {
    let policy = eu_age_policy();
    assert!(!policy.require_status);
    let now = 1_700_100_000;
    let mut revoked = status_list_issued_at(now - 60);
    revoked.encoded_list = vec![0b0000_0001];

    assert_eq!(
        evaluate_pid_at(&policy, "eu.age.v1", &revoked, now),
        PolicyDecision::Reject(vec![VpPolicyError::CredentialRevoked])
    );
}

#[test]
fn builtin_profiles_reject_foreign_claimset() {
    let ids = [
        "eu.pid.v1",
        "eu.pid.baseline.v1",
        "eu.eaa.v1",
        "eu.address.v1",
        "eu.age.v1",
        "eu.diploma.v1",
        "eu.driving_license.v1",
        "eu.professional_license.v1",
        "eu.passport.v1",
        "eu.health.v1",
        "eu.kyc.v1",
        "eu.company.v1",
        "eu.tax.v1",
        "eu.eidas-vid.v1",
    ];
    for id in ids {
        let policy = policy_for_claimset(id).unwrap();
        assert_eq!(policy.allowed_claimsets, Some(vec![id.to_owned()]), "{id}");
    }

    let status = status_list_issued_at(1_700_000_000);
    assert_eq!(
        evaluate_pid_at(&eu_pid_policy(), "eu.age.v1", &status, 1_700_000_000),
        PolicyDecision::Reject(vec![VpPolicyError::ClaimsetNotAllowed])
    );
}

#[test]
fn evaluation_rejects_disclosure_sets_over_the_policy_cap() {
    let policy = eu_pid_policy()
        .require_claim(
            "/claims/age",
            identity_credential_claims_core::DisclosureMode::Reveal,
        )
        .expect("valid reveal requirement");
    let disclosure = identity_presentation_vp_core::opening::encode_opening(
        &reallyme_ssi_proto::generated::proto::identity::credential::v1::ClaimOpeningView {
            claim_path: "/claims/age",
            salt: b"salt",
            value: b"42",
            index: 0,
            merkle_path: Vec::new().into(),
        },
    )
    .unwrap();
    let presentation = Presentation::SdJwtVc(Box::new(SdJwtVcPresentation {
        sd_jwt: "dummy".into(),
        disclosures: vec![disclosure; reallyme_vp_policy::MAX_POLICY_DISCLOSURES + 1],
        kb_jwt: None,
        vct: None,
        envelope_hash: None,
    }));
    let registry = empty_registry("eu.pid.v1");
    let qeaa = valid_qeaa();
    let status_list = status_list_issued_at(1_700_000_000);
    let verifier = AcceptAllStatusVerifier;

    let decision = evaluate(
        &policy,
        &EvaluationContext {
            binding_ok: true,
            now_unix: 1_700_000_000,
            presentation: &presentation,
            issuer_algorithm: Algorithm::Ed25519,
            holder_algorithm: Algorithm::Ed25519,
            claims_registry: &registry,
            claimset_id: "eu.pid.v1",
            status: Some(StatusContext {
                list: &status_list,
                verifier: &verifier,
            }),
            qeaa: Some(&qeaa),
            qeaa_audit_ok: Some(&qeaa),
        },
    );

    match decision {
        PolicyDecision::Reject(errors) => {
            assert!(errors.contains(&VpPolicyError::ProofInvalid));
        }
        _ => panic!("oversized disclosure set must be rejected"),
    }
}
