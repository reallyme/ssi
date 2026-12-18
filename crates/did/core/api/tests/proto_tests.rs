// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test coverage for this crate.
#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::expect_used)]

use reallyme_did_api::{
    create::create_did,
    proto::{did_to_proto_brotli, proto_brotli_to_did},
    CreateConfig, DidProfile,
};
use reallyme_did_core::update::{
    DidUpdateProposal, UpdateMetadata, UpdateOptions, UpdateRelationships,
};
use reallyme_did_core::validate::DomainVerificationEnv;

fn create_config(profile: DidProfile) -> CreateConfig {
    CreateConfig {
        profile: Some(profile),
        also_known_as: None,
        hardware_bound: None,
        biometric_protected: None,
        user_verification_method: None,
        device_model: None,
        services: None,
        update_policy: None,
        domain_verification: None,
        verification_methods: None,
        authentication: None,
        assertion: None,
        invocation: None,
        key_agreement: None,
        created: None,
    }
}

#[test]
fn proto_roundtrip_preserves_did_document() {
    let did = "did:me:proto-api";

    // --------------------------------------------------
    // 1. Create a DID via the API
    // --------------------------------------------------
    let mut cfg = create_config(DidProfile::CoreIdentity);
    cfg.created = Some("2025-01-01T00:00:00Z".into());

    let (doc, _ks) = create_did(cfg, did).expect("create_did failed");

    // Sanity: core fields
    assert!(doc.id.starts_with("did:me:bcna"));
    assert_ne!(doc.id, did);
    assert!(!doc.current_core.is_empty());
    assert!(!doc.core_cbor.is_empty());

    // --------------------------------------------------
    // 2. JSON → Proto (brotli)
    // --------------------------------------------------
    let proto_bytes = did_to_proto_brotli(&doc).expect("json → proto failed");

    assert!(!proto_bytes.is_empty(), "proto bytes must not be empty");

    // --------------------------------------------------
    // 3. Proto → JSON
    // --------------------------------------------------
    let roundtrip_doc = proto_brotli_to_did(&proto_bytes).expect("proto → json failed");

    // --------------------------------------------------
    // 4. Core invariants preserved
    // --------------------------------------------------
    assert_eq!(roundtrip_doc.id, doc.id);
    assert_eq!(roundtrip_doc.current_core, doc.current_core);
    assert_eq!(roundtrip_doc.sequence, doc.sequence);
    assert_eq!(roundtrip_doc.attestations, doc.attestations);

    // Verification methods preserved
    assert_eq!(roundtrip_doc.verification_method, doc.verification_method);

    // Update policy preserved
    let pol = roundtrip_doc
        .update_policy
        .as_ref()
        .expect("missing updatePolicy");
    assert!(!pol.allowed_verification_methods.is_empty());
    assert_eq!(pol.threshold, Some(2));

    // --------------------------------------------------
    // 5. DataIntegrityProof preserved (if present)
    // --------------------------------------------------
    if let Some(proof) = &doc.data_integrity_proof {
        let rt_proof = roundtrip_doc
            .data_integrity_proof
            .as_ref()
            .expect("missing proof after roundtrip");

        assert_eq!(rt_proof.proof_type, proof.proof_type);
        assert_eq!(rt_proof.cryptosuite, proof.cryptosuite);
        assert_eq!(rt_proof.verification_method, proof.verification_method);
        assert_eq!(rt_proof.jws, proof.jws);
    }
}

#[test]
fn independent_custodian_reopens_proposal_and_submits_generated_attestation() {
    use reallyme_crypto::core::Algorithm;
    use reallyme_ssi_proto::generated::proto::meid::did::v1::Attestation as ProtoAttestation;
    use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm;
    use reallyme_ssi_proto_codec::did::mapping::attestation_from_proto;

    let (previous, keys) =
        create_did(create_config(DidProfile::Messaging), "did:me:proposal").unwrap();
    let proposal = DidUpdateProposal::prepare(
        UpdateOptions {
            old: &previous,
            rotate: std::collections::HashMap::new(),
            allowed: vec!["#ed25519".to_owned()],
            threshold: None,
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
        },
        |_| None,
    )
    .unwrap();
    let wire = did_to_proto_brotli(proposal.document()).unwrap();
    let document = proto_brotli_to_did(&wire).unwrap();
    assert!(document.attestations.is_empty());
    let custodian_view = DidUpdateProposal::open(&previous, document).unwrap();
    assert_eq!(custodian_view.digest(), proposal.digest());

    let key = keys.get_private("#ed25519").unwrap();
    let signature =
        reallyme_crypto::dispatch::sign(Algorithm::Ed25519, &key, custodian_view.signing_input())
            .unwrap();
    let detached = ProtoAttestation::default()
        .with_alg(SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519)
        .with_vm("#ed25519".to_owned())
        .with_sig(signature);
    let received = attestation_from_proto(&detached).unwrap();
    assert!(proposal.verify_attestation(&received).is_ok());
    let finalized = proposal
        .finalize(
            vec![received.clone()],
            DomainVerificationEnv {
                resolve_txt: None,
                fetch_url: None,
            },
        )
        .unwrap();
    assert_eq!(finalized.sequence, 2);
    assert_eq!(finalized.attestations, [received]);
}
