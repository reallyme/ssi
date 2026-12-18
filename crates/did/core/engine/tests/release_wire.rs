// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared protobuf release fixtures verified by SSI.

use base64::{engine::general_purpose::STANDARD, Engine};
use buffa::Message;
use reallyme_did_core::{verify_core_history, CoreHistoryErrorReason};
use reallyme_ssi_proto::generated::proto::meid::did::v1::CoreEnvelope;
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
struct TransportVector {
    did: String,
    envelopes: Vec<EncodedEnvelope>,
}

#[derive(Deserialize)]
struct EncodedEnvelope {
    wire: String,
}

#[test]
fn shared_v1_wire_rotates_and_closes_authenticated_mandate_roles() {
    let source = std::env::var_os("DIDME_PROTO_ROOT").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../../../me-id/protos"),
        std::path::PathBuf::from,
    );
    let data = std::fs::read(source.join("vectors/did-core-transport.json")).unwrap();
    let fixture: TransportVector = serde_json::from_slice(&data).unwrap();
    let envelopes: Vec<_> = fixture
        .envelopes
        .iter()
        .map(|entry| {
            CoreEnvelope::decode_from_slice(&STANDARD.decode(&entry.wire).unwrap()).unwrap()
        })
        .collect();
    let genesis = verify_core_history(&fixture.did, &envelopes[..1]).unwrap();
    let before = genesis.mandate_policy().unwrap();
    assert!(before.threshold > 0);
    let rotated = verify_core_history(&fixture.did, &envelopes[..2]).unwrap();
    let after = rotated.mandate_policy().unwrap();
    assert_ne!(before.status_key.multikey, after.status_key.multikey);
    assert_ne!(genesis.envelope().cid, rotated.envelope().cid);
    assert!(verify_core_history(&fixture.did, &envelopes)
        .unwrap()
        .is_terminal());
    assert!(verify_core_history(&fixture.did, &envelopes)
        .unwrap()
        .mandate_policy()
        .is_err());

    let mut invalid = envelopes.clone();
    invalid[1].attestations.clear();
    assert_eq!(
        verify_core_history(&fixture.did, &invalid)
            .err()
            .unwrap()
            .reason,
        CoreHistoryErrorReason::Attestation
    );
    assert!(verify_core_history("did:me:me1072e0a7myhee5da50wt3tu2a9sds44xv", &envelopes).is_err());
}
