// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent custody and final authorization of an exact did:me successor.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use identity_core_primitives::algorithm_map::alg_str_to_alg;
use identity_core_primitives::Algorithm;
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::core::Algorithm as CryptoAlgorithm;
use reallyme_crypto::dispatch::sign;
use reallyme_crypto::sha2::digest;
use reallyme_did_core::update::{DidUpdateProposal, UpdateError};
use reallyme_did_core::validate::limits::MAX_CONTROLLERS;
use reallyme_did_core::validate::{
    validate_did_document_transition, validate_public_did_document_transition,
    DomainVerificationEnv,
};
use reallyme_did_core::{
    build_profile, create_engine, create_public_did_document, generate_did_me,
    generate_keypair_for_algorithm, public_key_to_multikey_for_algorithm, CoreVerificationMethod,
    DidProfile, UpdateMetadata, UpdateOptions, UpdatePolicy, UpdateRelationships,
    CORE_SIGNATURE_DOMAIN_TAG,
};
use reallyme_did_types::{Attestation, Controller, DIDDocument};
use zeroize::Zeroizing;

const ED25519: &str = "#ed25519";
const ML_DSA: &str = "#mldsa87-auth";
const NONCE: [u8; 16] = [5; 16];

struct Fixture {
    previous: DIDDocument,
    secrets: HashMap<String, Zeroizing<Vec<u8>>>,
}

impl Fixture {
    fn new(threshold: u64, public_v1: bool) -> Self {
        let mut options = build_profile(DidProfile::CoreIdentity, "did:me:unassigned");
        // Keep the default-profile category-five role and use the existing
        // ML-DSA method as update authority for the threshold scenario.
        options.allowed_verification_methods = vec![ED25519.to_owned(), ML_DSA.to_owned()];
        options.invocation = options.allowed_verification_methods.clone();
        options.threshold = Some(threshold);
        options.created = Some("2026-01-01T00:00:00Z".to_owned());
        let mut controller_keys = Vec::new();
        let mut secrets = HashMap::new();
        for method in &mut options.controller_keys {
            let algorithm = alg_str_to_alg(method.algorithm.as_deref().unwrap()).unwrap();
            if algorithm == Algorithm::SlhDsaSha2_256s {
                continue;
            }
            let (public, secret) = generate_keypair_for_algorithm(algorithm).unwrap();
            method.public_key_multibase =
                public_key_to_multikey_for_algorithm(algorithm, &public).unwrap();
            controller_keys.push(CoreVerificationMethod {
                id: method.id.clone(),
                vm_type: method.vm_type.clone(),
                algorithm,
                public_key_multibase: method.public_key_multibase.clone(),
            });
            secrets.insert(method.id.clone(), secret);
        }
        options
            .controller_keys
            .retain(|method| !method.public_key_multibase.is_empty());
        controller_keys.sort_by(|left, right| left.id.cmp(&right.id));
        options.id = generate_did_me(
            &NONCE,
            &UpdatePolicy {
                allowed_verification_methods: options.allowed_verification_methods.clone(),
                threshold: options.threshold,
            },
            &controller_keys,
        )
        .unwrap();
        options.controller = vec![options.id.clone()];
        options.nonce = Some(NONCE.to_vec());
        for method in &mut options.controller_keys {
            method.controller.clone_from(&options.id);
        }
        let lookup = |id: &str| secrets.get(id).map(|key| key.to_vec());
        let previous = if public_v1 {
            create_public_did_document(&options, lookup)
        } else {
            create_engine(&options, lookup)
        }
        .unwrap()
        .document;
        Self { previous, secrets }
    }

    fn attest(&self, method: &str, algorithm: CryptoAlgorithm, input: &[u8]) -> Attestation {
        let key = self.secrets.get(method).unwrap();
        attestation(method, algorithm, key, input)
    }
}

fn attestation(
    method: &str,
    algorithm: CryptoAlgorithm,
    secret: &[u8],
    input: &[u8],
) -> Attestation {
    let signature = sign(algorithm, secret, input).unwrap();
    Attestation {
        vm: method.to_owned(),
        alg: algorithm.as_str().to_owned(),
        sig: bytes_to_base64url(&signature),
    }
}

fn options(previous: &DIDDocument) -> UpdateOptions<'_> {
    let policy = previous.update_policy.as_ref().unwrap();
    UpdateOptions {
        old: previous,
        rotate: HashMap::new(),
        allowed: policy.allowed_verification_methods.clone(),
        threshold: policy.threshold,
        deactivate: false,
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
    }
}

fn env() -> DomainVerificationEnv<'static> {
    DomainVerificationEnv {
        resolve_txt: None,
        fetch_url: None,
    }
}

#[test]
fn two_independent_custodians_authorize_the_projection_bound_proposal() {
    let fixture = Fixture::new(2, false);
    let previous = &fixture.previous;
    let mut options = options(previous);
    options.allowed = vec![ML_DSA.to_owned()];
    options.threshold = Some(1);
    let proposal = DidUpdateProposal::prepare(options, |_| None).unwrap();
    assert!(proposal.document().attestations.is_empty());
    let core = base64url_to_bytes(&proposal.document().core_cbor).unwrap();
    assert_eq!(
        proposal
            .signing_input()
            .strip_prefix(CORE_SIGNATURE_DOMAIN_TAG),
        Some(core.as_slice())
    );
    assert_eq!(
        proposal.digest().as_bytes(),
        digest(proposal.signing_input()).as_bytes()
    );

    let reopen = || DidUpdateProposal::open(previous, proposal.document().clone()).unwrap();
    let first = fixture.attest(ED25519, CryptoAlgorithm::Ed25519, proposal.signing_input());
    let second = fixture.attest(ML_DSA, CryptoAlgorithm::MlDsa87, reopen().signing_input());
    assert_eq!(proposal.digest(), reopen().digest());
    assert!(proposal.verify_attestation(&first).is_ok());
    assert!(reopen().verify_attestation(&second).is_ok());

    assert_eq!(
        reopen().finalize(vec![second.clone()], env()).err(),
        Some(UpdateError::PolicyViolation)
    );
    assert_eq!(
        reopen()
            .finalize(vec![first.clone(), first.clone(), second.clone()], env())
            .err(),
        Some(UpdateError::PolicyViolation)
    );
    let final_document = proposal.finalize(vec![second, first], env()).unwrap();
    assert!(validate_did_document_transition(previous, &final_document, env()).ok);
    assert_eq!(final_document.sequence, 2);
    assert_eq!(
        final_document.prev.as_deref(),
        Some(previous.current_core.as_str())
    );
    assert_eq!(final_document.capability_invocation, [ML_DSA]);
    assert!(final_document
        .attestations
        .iter()
        .map(|proof| proof.vm.as_str())
        .eq([ED25519, ML_DSA]));
}

#[test]
fn individual_verification_uses_previous_committed_keys_and_policy() {
    let fixture = Fixture::new(2, false);
    let (replacement_public, replacement_secret) =
        generate_keypair_for_algorithm(Algorithm::Ed25519).unwrap();
    let replacement =
        public_key_to_multikey_for_algorithm(Algorithm::Ed25519, &replacement_public).unwrap();
    let mut update = options(&fixture.previous);
    update.rotate.insert(ED25519.to_owned(), true);
    let proposal =
        DidUpdateProposal::prepare(update, |id| (id == ED25519).then(|| replacement.clone()))
            .unwrap();

    let mut swapped_projection = fixture.previous.clone();
    swapped_projection
        .verification_method
        .iter_mut()
        .find(|method| method.id == ED25519)
        .unwrap()
        .public_key_multibase = replacement;
    assert_eq!(
        DidUpdateProposal::prepare(options(&swapped_projection), |_| None).err(),
        Some(UpdateError::InvalidState)
    );
    let reopened =
        DidUpdateProposal::open(&swapped_projection, proposal.document().clone()).unwrap();
    let authorized = fixture.attest(ED25519, CryptoAlgorithm::Ed25519, reopened.signing_input());
    let replacement_signature = attestation(
        ED25519,
        CryptoAlgorithm::Ed25519,
        &replacement_secret,
        reopened.signing_input(),
    );
    assert!(reopened.verify_attestation(&authorized).is_ok());
    assert_eq!(
        reopened.verify_attestation(&replacement_signature),
        Err(UpdateError::InvalidAttestation)
    );
    let mut not_allowed = authorized;
    not_allowed.vm = "#p256".to_owned();
    assert_eq!(
        reopened.verify_attestation(&not_allowed),
        Err(UpdateError::PolicyViolation)
    );
}

#[test]
fn rejects_proposal_and_signing_input_substitution() {
    let fixture = Fixture::new(2, false);
    let previous = &fixture.previous;
    let proposal = DidUpdateProposal::prepare(options(previous), |_| None).unwrap();
    let mut alternate = options(previous);
    alternate.metadata.hardware_bound = Some(true);
    let alternate = DidUpdateProposal::prepare(alternate, |_| None).unwrap();
    assert_ne!(proposal.digest(), alternate.digest());
    let signed = fixture.attest(ED25519, CryptoAlgorithm::Ed25519, proposal.signing_input());
    assert_eq!(
        alternate.verify_attestation(&signed),
        Err(UpdateError::InvalidAttestation)
    );
    let hashed = fixture.attest(
        ED25519,
        CryptoAlgorithm::Ed25519,
        proposal.digest().as_bytes(),
    );
    assert_eq!(
        proposal.verify_attestation(&hashed),
        Err(UpdateError::InvalidAttestation)
    );

    let mut wrong_link = proposal.document().clone();
    wrong_link.prev = None;
    assert_eq!(
        DidUpdateProposal::open(previous, wrong_link).err(),
        Some(UpdateError::InvalidPrev)
    );
    let mut wrong_sequence = proposal.document().clone();
    wrong_sequence.sequence = 3;
    assert_eq!(
        DidUpdateProposal::open(previous, wrong_sequence).err(),
        Some(UpdateError::InvalidSequence)
    );
    let mut wrong_cid = proposal.document().clone();
    wrong_cid.current_core.clone_from(&previous.current_core);
    assert_eq!(
        DidUpdateProposal::open(previous, wrong_cid).err(),
        Some(UpdateError::InvalidState)
    );
    let mut signed_proposal = proposal.document().clone();
    signed_proposal.attestations.push(signed);
    assert_eq!(
        DidUpdateProposal::open(previous, signed_proposal).err(),
        Some(UpdateError::InvalidState)
    );
}

#[test]
fn public_v1_uses_the_preceding_explicit_key_policy() {
    let fixture = Fixture::new(1, true);
    let previous = &fixture.previous;
    let proposal = DidUpdateProposal::prepare_public_v1(options(previous), |_| None).unwrap();
    assert_eq!(
        DidUpdateProposal::open(previous, proposal.document().clone()).err(),
        Some(UpdateError::InvalidState)
    );
    let reopen = DidUpdateProposal::open_public_v1(previous, proposal.document().clone()).unwrap();
    let ed = fixture.attest(ED25519, CryptoAlgorithm::Ed25519, proposal.signing_input());
    let pq = fixture.attest(ML_DSA, CryptoAlgorithm::MlDsa87, proposal.signing_input());
    assert!(reopen.verify_attestation(&ed).is_ok());
    let classical = reopen.finalize(vec![ed], env()).unwrap();
    assert!(validate_public_did_document_transition(previous, &classical, env()).ok);
    assert!(classical.capability_invocation.is_empty());
    let final_document = proposal.finalize(vec![pq], env()).unwrap();
    assert!(validate_public_did_document_transition(previous, &final_document, env()).ok);
}

#[test]
fn controller_replacement_signs_the_exact_canonical_successor() {
    let fixture = Fixture::new(2, true);
    let other = Fixture::new(2, true);
    let previous = &fixture.previous;
    let replacement = other.previous.id.as_str();
    let prepare = |controllers: &[&str]| {
        DidUpdateProposal::prepare_public_v1_controller_replacement(previous, controllers).unwrap()
    };
    let proposal = prepare(&[replacement, &previous.id]);
    assert_eq!(
        proposal.digest(),
        prepare(&[&previous.id, replacement]).digest()
    );

    let reopened =
        DidUpdateProposal::open_public_v1(previous, proposal.document().clone()).unwrap();
    assert_eq!(proposal.digest(), reopened.digest());
    let ed = fixture.attest(ED25519, CryptoAlgorithm::Ed25519, proposal.signing_input());
    let pq = fixture.attest(ML_DSA, CryptoAlgorithm::MlDsa87, reopened.signing_input());
    let verified = reopened.finalize(vec![ed, pq], env()).unwrap();
    assert!(validate_public_did_document_transition(previous, &verified, env()).ok);
    let mut expected = vec![previous.id.clone(), replacement.to_owned()];
    expected.sort_unstable();
    assert!(matches!(verified.controller, Controller::Multiple(ref actual) if actual == &expected));
    assert_eq!(verified.id, previous.id);
    assert_eq!(
        verified.prev.as_deref(),
        Some(previous.current_core.as_str())
    );
    assert_eq!(verified.sequence, 2);
    assert_eq!(verified.context, previous.context);
    assert_eq!(verified.verification_method, previous.verification_method);
    assert_eq!(verified.update_policy, previous.update_policy);
    assert_eq!(verified.authentication, previous.authentication);
    assert_eq!(verified.assertion_method, previous.assertion_method);
    assert_eq!(verified.key_agreement, previous.key_agreement);
    assert_eq!(
        verified.capability_invocation,
        previous.capability_invocation
    );
    assert_eq!(verified.service, previous.service);
}

#[test]
fn controller_replacement_rejects_invalid_sets_and_missing_previous_authority() {
    let fixture = Fixture::new(2, false);
    let other = Fixture::new(2, false);
    let previous = &fixture.previous;
    let replacement = other.previous.id.as_str();
    let oversized = [replacement; MAX_CONTROLLERS + 1];
    for invalid in [
        &[][..],
        &["did:web:example.com"],
        &["did:me:invalid-checksum"],
        &[previous.id.as_str()],
        &[replacement, replacement],
        &oversized,
    ] {
        assert_eq!(
            DidUpdateProposal::prepare_controller_replacement(previous, invalid).err(),
            Some(UpdateError::InvalidControllerReplacement)
        );
    }
    let prepare =
        || DidUpdateProposal::prepare_controller_replacement(previous, &[replacement]).unwrap();
    let proposal = prepare();
    let untrusted = other.attest(ED25519, CryptoAlgorithm::Ed25519, proposal.signing_input());
    assert_eq!(
        proposal.verify_attestation(&untrusted),
        Err(UpdateError::InvalidAttestation)
    );
    let pq = fixture.attest(ML_DSA, CryptoAlgorithm::MlDsa87, proposal.signing_input());
    assert_eq!(
        prepare().finalize(vec![pq.clone()], env()).err(),
        Some(UpdateError::PolicyViolation)
    );
    assert_eq!(
        prepare().finalize(vec![untrusted, pq.clone()], env()).err(),
        Some(UpdateError::InvalidAttestation)
    );
    let ed = fixture.attest(ED25519, CryptoAlgorithm::Ed25519, proposal.signing_input());
    let signed = proposal.finalize(vec![ed, pq], env()).unwrap();
    assert!(matches!(signed.controller, Controller::Single(ref actual) if actual == replacement));
    assert!(validate_did_document_transition(previous, &signed, env()).ok);
}
