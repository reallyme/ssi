// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Security invariants for generated presentation protobuf owners.

#![cfg(feature = "generated")]
#![allow(missing_docs)]

use buffa::sensitive::{Map, ZeroizeOnDrop};
use buffa::{DecodeOptions, Message};
use reallyme_ssi_proto::generated::proto::identity::presentation::v1 as pb;
#[test]
fn sd_jwt_debug_is_redacted() {
    const SD_JWT: &str = "sensitive.header.payload.signature";
    const DISCLOSURE: &str = "sensitive-disclosure";
    const KB_JWT: &str = "sensitive.key.binding.jwt";

    let message = pb::SdJwtVcPresentation {
        sd_jwt: SD_JWT.into(),
        disclosures: [DISCLOSURE.into()].into_iter().collect(),
        kb_jwt: Some(KB_JWT.into()),
        vct: Some("credential-type".into()),
        envelope_hash: Some(vec![7_u8; 32].into()),
    };

    let debug = format!("{message:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(SD_JWT));
    assert!(!debug.contains(DISCLOSURE));
    assert!(!debug.contains(KB_JWT));
}

#[test]
fn zk_proof_debug_is_redacted() {
    const PROOF_MARKER: u8 = 0xA7;

    let mut public_inputs = Map::default();
    public_inputs.insert("sensitive-input".into(), vec![PROOF_MARKER; 32].into());
    let message = pb::ZkProof {
        circuit_id: "sensitive-circuit".into(),
        circuit_version: "sensitive-version".into(),
        vk_id: "sensitive-verification-key".into(),
        proof_bytes: vec![PROOF_MARKER; 64].into(),
        public_inputs,
        proof_suite: Default::default(),
        artifact_manifest_sha256: vec![PROOF_MARKER; 32].into(),
    };

    let debug = format!("{message:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("sensitive-circuit"));
    assert!(!debug.contains("sensitive-input"));
}

#[test]
fn presentation_merge_clears_the_owner_when_a_nested_field_fails() {
    fn assert_guard<T: ZeroizeOnDrop>() {}
    assert_guard::<pb::Presentation>();
    assert_guard::<pb::PresentationView<'_>>();
    assert_guard::<pb::SdJwtVcPresentation>();
    assert_guard::<pb::ZkProof>();

    let mut parsed = pb::Presentation::default().with_kind(
        pb::__buffa::oneof::presentation::Kind::Mdoc(Box::new(pb::MdocPresentation {
            device_response: vec![1].into(),
            envelope_hash: None,
            doc_type: None,
        })),
    );
    // The mdoc's deviceResponse decodes first, then envelopeHash fails.
    let malformed = [0x1a, 0x06, 0x0a, 0x01, 0x08, 0x12, 0x03, 0x11];
    assert!(DecodeOptions::new()
        .clear_on_merge_error()
        .reject_unknown_fields()
        .merge_from_slice(&mut parsed, &malformed)
        .is_err());
    assert_eq!(parsed, pb::Presentation::default());
    assert!(pb::Presentation::decode(&mut malformed.as_slice()).is_err());
}
