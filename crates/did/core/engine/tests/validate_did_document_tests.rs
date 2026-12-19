// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test coverage for this crate.
#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::expect_used)]

use identity_core_primitives::Algorithm;
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_did_core::projection_binding::{ProjectionBinding, projection_binding_hash};
use reallyme_did_core::validate::{
    DidValidationCode, DidValidationIssue, DomainVerificationEnv, validate_did_document,
};
use reallyme_did_core::{
    Canonical, CoreVerificationMethod, DidCore, UpdatePolicy, default_context,
    genesis_identifier_for_core, sign_core,
};
use reallyme_did_types::{Controller, DIDDocument, DataIntegrityProof, VerificationMethod};

fn has_code(errors: &[DidValidationIssue], code: DidValidationCode) -> bool {
    errors.iter().any(|issue| issue.code == code)
}

/// Build a minimal valid DIDDocument + core snapshot
fn make_valid_doc() -> DIDDocument {
    make_valid_doc_with_dns_binding(false)
}

fn make_valid_doc_with_dns_binding(include_dns_binding: bool) -> DIDDocument {
    use reallyme_crypto::core::Algorithm as CryptoAlgorithm;
    use reallyme_crypto::dispatch::{generate_keypair, public_key_to_multikey};

    // --------------------------------------------------
    // 1. Generate a real Ed25519 keypair
    // --------------------------------------------------
    let (public, secret) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();

    let multikey = public_key_to_multikey(CryptoAlgorithm::Ed25519, &public).unwrap();

    // --------------------------------------------------
    // 2. Build core
    // --------------------------------------------------
    let nonce = vec![0; 16];
    let update_policy = UpdatePolicy {
        allowed_verification_methods: vec!["#k1".into()],
        threshold: None,
    };
    let controller_keys = vec![CoreVerificationMethod {
        id: "#k1".into(),
        vm_type: "Multikey".into(),
        algorithm: Algorithm::Ed25519,
        public_key_multibase: multikey.clone(),
    }];
    let mut core = DidCore {
        id: String::new(),
        sequence: 1,
        nonce: Some(nonce),
        controller: vec![String::new()],
        controller_keys,
        authentication: vec!["#k1".into()],
        assertion: vec![],
        key_agreement: vec![],
        services: vec![],
        projection_hash: [0; 32],
        update_policy,
        prev: None,
    };

    let did = genesis_identifier_for_core(&core).unwrap();
    core.id.clone_from(&did);
    core.controller = vec![did.clone()];
    let domain_verification = if include_dns_binding {
        vec![reallyme_did_types::DomainVerification {
            verification_type: "DnsTxtVerification".into(),
            method: "dns".into(),
            domain: "example.com".into(),
            dns: Some(reallyme_did_types::DNSBinding {
                record_name: "_did".into(),
                txt_value: did.clone(),
            }),
            wellknown: None,
        }]
    } else {
        Vec::new()
    };
    let projection_hash = projection_binding_hash(&ProjectionBinding {
        context: &default_context(),
        also_known_as: &[],
        hardware_bound: None,
        biometric_protected: None,
        user_verification_method: None,
        device_model: None,
        key_history: &[],
        domain_verification: &domain_verification,
        eudi_level_of_assurance: None,
        eudi_schema_version: None,
    })
    .unwrap();

    core.projection_hash = projection_hash;
    let core_cbor = core.canonical_cbor().unwrap();
    let core_cid = reallyme_did_core::compute_core_cid(&core).unwrap();
    let core_attestations = sign_core(&core, &core.controller_keys, &["#k1".into()], |id| {
        if id == "#k1" {
            Some(secret.to_vec())
        } else {
            None
        }
    })
    .unwrap();
    let attestations = core_attestations
        .into_iter()
        .map(|a| reallyme_did_types::Attestation {
            alg: a.algorithm,
            vm: a.verification_method,
            sig: a.signature,
        })
        .collect();

    // --------------------------------------------------
    // 3. Build DID Document projection
    // --------------------------------------------------
    DIDDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".into(),
            "https://w3id.org/security/multikey/v1".into(),
            "https://did-me.org/ns/did-me/v1".into(),
        ],
        id: did.clone(),
        controller: Controller::Single(did.clone()),
        sequence: 1,
        prev: None,
        nonce: Some("AAAAAAAAAAAAAAAAAAAAAA".into()),
        core_cbor: bytes_to_base64url(&core_cbor),
        current_core: core_cid,
        key_history: vec![],

        verification_method: vec![VerificationMethod {
            id: "#k1".into(),
            vm_type: "Multikey".into(),
            controller: did,
            algorithm: Some("Ed25519".into()),
            public_key_multibase: multikey,
        }],

        authentication: vec!["#k1".into()],
        assertion_method: vec![],
        capability_invocation: vec!["#k1".into()],
        key_agreement: vec![],
        service: vec![],

        update_policy: Some(reallyme_did_types::UpdatePolicy {
            allowed_verification_methods: vec!["#k1".into()],
            threshold: None,
        }),

        attestations,
        data_integrity_proof: None,
        also_known_as: vec![],
        hardware_bound: None,
        biometric_protected: None,
        user_verification_method: None,
        eudi_level_of_assurance: None,
        eudi_schema_version: None,
        device_model: None,
        domain_verification,
    }
}

#[test]
fn valid_document_passes_full_validation() {
    let doc = make_valid_doc();

    let env = DomainVerificationEnv {
        resolve_txt: None,
        fetch_url: None,
    };

    let res = validate_did_document(&doc, env);

    assert!(res.ok, "{:?}", res.errors);
    assert!(res.errors.is_empty());
    assert!(res.warnings.is_empty());
    assert!(res.core.is_some());
}

#[test]
fn present_data_integrity_proof_must_verify() {
    let mut doc = make_valid_doc();
    doc.data_integrity_proof = Some(DataIntegrityProof {
        proof_type: "WrongProofType".into(),
        cryptosuite: Some("unsupported-suite".into()),
        proof_purpose: Some("assertionMethod".into()),
        verification_method: Some("#p256".into()),
        created: Some("2026-01-01T00:00:00Z".into()),
        jws: Some("a.b.c".into()),
    });

    let res = validate_did_document(
        &doc,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    );

    assert!(!res.ok);
    assert!(has_code(
        &res.errors,
        DidValidationCode::DataIntegrityProofInvalid
    ));
}

#[test]
fn structural_error_short_circuits_validation() {
    let mut doc = make_valid_doc();
    doc.id = "".into(); // invalid DID

    let res = validate_did_document(
        &doc,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    );

    assert!(!res.ok);
    assert!(
        res.core.is_none(),
        "core must not be decoded on structural failure"
    );
}

#[test]
fn core_validation_error_is_reported() {
    let mut doc = make_valid_doc();
    doc.current_core = "bafyINVALID".into();

    let res = validate_did_document(
        &doc,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    );

    assert!(!res.ok);
    assert!(has_code(&res.errors, DidValidationCode::CoreCidMismatch));
}

#[test]
fn domain_verification_failure_is_reported() {
    let doc = make_valid_doc_with_dns_binding(true);

    let env = DomainVerificationEnv {
        resolve_txt: Some(&|_domain| Ok(vec!["did:me:OTHER".into()])),
        fetch_url: None,
    };

    let res = validate_did_document(&doc, env);

    assert!(!res.ok);
    assert!(
        has_code(&res.errors, DidValidationCode::DomainVerificationFailed),
        "{:?}",
        res.errors
    );
}

#[test]
fn verification_method_semantic_error_is_reported() {
    let mut doc = make_valid_doc();

    doc.verification_method.push(VerificationMethod {
        id: "#k1".into(),
        vm_type: "Multikey".into(),
        controller: "did:me:OTHER".into(), // invalid controller
        algorithm: Some("Ed25519".into()),
        public_key_multibase: "zInvalid".into(),
    });

    let res = validate_did_document(
        &doc,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    );

    assert!(!res.ok);
    assert!(
        has_code(&res.errors, DidValidationCode::CoreProjectionMismatch)
            || has_code(&res.errors, DidValidationCode::VerificationMethodInvalid),
        "{:?}",
        res.errors
    );
}
