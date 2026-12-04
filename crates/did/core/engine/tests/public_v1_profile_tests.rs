// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Interoperability tests for signed records from the did:me v1 specification.
#![allow(clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use identity_core_primitives::{alg_str_to_alg, Algorithm};
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_codec::cbor::{decode_dag_cbor, CborValue};
use reallyme_data_integrity::sign::{sign_did_me_cid_proof, DataIntegritySignInput};
use reallyme_data_integrity::DataIntegrityCryptosuite;
use reallyme_did_core::validate::{
    validate_public_did_document, DidValidationCode, DomainVerificationEnv,
};
use reallyme_did_core::{
    build_profile, create_public_did_document, generate_did_me, generate_keypair_for_algorithm,
    public_key_to_multikey_for_algorithm, update_public_did_document,
    validate_public_did_document_transition, CoreVerificationMethod, DidProfile, UpdateMetadata,
    UpdateOptions, UpdatePolicy, UpdateRelationships,
};
use reallyme_did_types::{parse_did_document_json, DIDDocument, VerificationMethod};
use serde_json::{json, Value};
use std::collections::HashMap;

fn env() -> DomainVerificationEnv<'static> {
    DomainVerificationEnv {
        resolve_txt: None,
        fetch_url: None,
    }
}

fn project_case(case: &Value) -> DIDDocument {
    let encoded = case["core_cbor"].as_str().unwrap();
    let mut core = decode_dag_cbor(&base64url_to_bytes(encoded).unwrap()).unwrap();
    let CborValue::Map(fields) = &mut core else {
        panic!("fixture core must be a map");
    };
    let nonce_index = fields.iter().position(|(key, _)| key == "nonce").unwrap();
    let (_, nonce) = fields.swap_remove(nonce_index);
    let CborValue::Bytes(nonce) = &nonce else {
        panic!("fixture nonce must be a byte string");
    };
    let core = reallyme_did_core::canonical::cbor_to_json_value(&core).unwrap();
    let keys = core["controllerKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| {
            let mut key: Value = key.clone();
            key["controller"] = case["did"].clone();
            serde_json::from_value::<VerificationMethod>(key).unwrap()
        })
        .collect::<Vec<_>>();
    let mut doc = json!({
        "@context": reallyme_did_core::default_context(),
        "id": case["did"],
        "controller": core["controller"],
        "sequence": 1,
        "nonce": bytes_to_base64url(nonce),
        "currentCore": case["current_core"],
        "coreCbor": encoded,
        "keyHistory": [],
        "verificationMethod": keys,
        "authentication": core["authenticationKeys"],
        "assertionMethod": core["assertionKeys"],
        "keyAgreement": core["keyAgreementKeys"],
        "capabilityInvocation": core["updatePolicy"]["allowedVerificationMethods"],
        "updatePolicy": core["updatePolicy"],
        "attestations": case["attestations"],
    });
    if let Some(proof) = case.get("proof") {
        doc["proof"] = proof.clone();
    }
    parse_did_document_json(&serde_json::to_vec(&doc).unwrap()).unwrap()
}

fn verify_cases(fixture: &str) {
    let matrix: Value = serde_json::from_str(fixture).unwrap();
    for case in matrix["cases"].as_array().unwrap() {
        let doc = project_case(case);
        let result = validate_public_did_document(&doc, env());
        assert!(result.ok, "{}: {:?}", case["name"], result.errors);
        assert!(
            result.warnings.is_empty(),
            "{}: {:?}",
            case["name"],
            result.warnings
        );
    }
}

#[test]
fn published_v1_profile_vectors_authenticate() {
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/didme-v1-profile-vectors.json"
    ))
    .unwrap();
    verify_cases(&fixture);
}

#[test]
#[ignore = "requires the specification repository's full default-profile matrix"]
fn full_v1_profile_matrix_authenticates() {
    let path = std::env::var_os("DIDME_V1_PROFILE_MATRIX").unwrap();
    let fixture = std::fs::read_to_string(path).unwrap();
    verify_cases(&fixture);
}

#[test]
fn cid_proof_cannot_replace_a_category_five_attestation() {
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/didme-v1-profile-vectors.json"
    ))
    .unwrap();
    let matrix: Value = serde_json::from_str(&fixture).unwrap();
    let mut doc = project_case(&matrix["cases"][1]);
    assert!(doc.data_integrity_proof.is_some());
    doc.attestations
        .retain(|attestation| attestation.alg == "Ed25519");
    let result = validate_public_did_document(&doc, env());
    assert!(!result.ok);
    assert!(result
        .errors
        .iter()
        .any(|issue| issue.code == DidValidationCode::AttestationPolicyNotSatisfied));
}

#[test]
fn malformed_cid_proof_does_not_change_core_authenticity() {
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/didme-v1-profile-vectors.json"
    ))
    .unwrap();
    let matrix: Value = serde_json::from_str(&fixture).unwrap();
    let mut doc = project_case(&matrix["cases"][1]);
    doc.data_integrity_proof.as_mut().unwrap().jws = Some("invalid".into());
    let result = validate_public_did_document(&doc, env());
    assert!(result.ok);
    assert!(result
        .warnings
        .iter()
        .any(|issue| issue.code == DidValidationCode::DataIntegrityProofInvalid));
}

#[test]
fn public_creation_proof_and_deactivation_use_the_correct_keys() {
    let mut options = build_profile(DidProfile::CoreIdentity, "did:me:unassigned");
    options.controller_keys.push(VerificationMethod {
        id: "#cid-proof".into(),
        vm_type: "Multikey".into(),
        controller: options.id.clone(),
        algorithm: Some("SLH-DSA-SHA2-128s".into()),
        public_key_multibase: String::new(),
    });
    options.assertion.push("#cid-proof".into());
    let mut secrets = HashMap::new();
    let mut keys = Vec::new();
    for method in &mut options.controller_keys {
        let algorithm = alg_str_to_alg(method.algorithm.as_deref().unwrap()).unwrap();
        let (public, secret) = generate_keypair_for_algorithm(algorithm).unwrap();
        let multikey = public_key_to_multikey_for_algorithm(algorithm, &public).unwrap();
        method.public_key_multibase = multikey.clone();
        secrets.insert(method.id.clone(), secret);
        keys.push(CoreVerificationMethod {
            id: method.id.clone(),
            vm_type: method.vm_type.clone(),
            algorithm,
            public_key_multibase: multikey,
        });
    }
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    let nonce = [33; 16];
    options.id = generate_did_me(
        &nonce,
        &UpdatePolicy {
            allowed_verification_methods: options.allowed_verification_methods.clone(),
            threshold: options.threshold,
        },
        &keys,
    )
    .unwrap();
    options.controller = vec![options.id.clone()];
    options.nonce = Some(nonce.to_vec());
    for method in &mut options.controller_keys {
        method.controller = options.id.clone();
    }
    let lookup = |reference: &str| secrets.get(reference).map(|secret| secret.to_vec());
    let mut doc = create_public_did_document(&options, lookup)
        .unwrap()
        .document;
    doc.data_integrity_proof = Some(
        sign_did_me_cid_proof(&DataIntegritySignInput {
            cryptosuite: DataIntegrityCryptosuite::SlhDsaSha2_128sJwsCid2026,
            current_core: &doc.current_core,
            secret_key: &secrets["#cid-proof"],
            verification_method: "#cid-proof",
            created: "",
        })
        .unwrap(),
    );
    let result = validate_public_did_document(&doc, env());
    assert!(result.ok && result.warnings.is_empty(), "{result:?}");

    let deactivation = || UpdateOptions {
        old: &doc,
        rotate: HashMap::new(),
        allowed: vec![],
        threshold: None,
        deactivate: true,
        services: None,
        domain_verification: None,
        relationships: UpdateRelationships::inherit(),
        metadata: UpdateMetadata {
            also_known_as: None,
            hardware_bound: None,
            biometric_protected: None,
            user_verification_method: None,
            device_model: None,
        },
        created: None,
    };
    let only_assertion_key =
        |reference: &str| (reference == "#cid-proof").then(|| secrets[reference].to_vec());
    assert!(update_public_did_document(deactivation(), only_assertion_key, |_| None).is_err());
    let mut terminal = update_public_did_document(deactivation(), lookup, |_| None).unwrap();
    assert!(validate_public_did_document_transition(&doc, &terminal, env()).ok);
    terminal
        .attestations
        .retain(|attestation| attestation.alg == Algorithm::Ed25519.canonical_name());
    assert!(!validate_public_did_document_transition(&doc, &terminal, env()).ok);
}
