// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared protobuf release fixtures verified by SSI.

use base64::{engine::general_purpose::STANDARD, Engine};
use buffa::Message;
use reallyme_did_core::{verify_core_history, CoreHistoryError, CoreHistoryErrorReason};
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

#[derive(Debug, thiserror::Error)]
enum FixtureError {
    #[error("transport vector could not be read")]
    Read,
    #[error("transport vector is malformed")]
    Shape,
    #[error("transport vector contains an invalid protobuf envelope")]
    Envelope,
    #[error(transparent)]
    Verify(#[from] CoreHistoryError),
}

#[test]
fn shared_v1_wire_rotates_and_closes_authenticated_mandate_roles() -> Result<(), FixtureError> {
    let source = std::env::var_os("DIDME_PROTO_ROOT").map_or_else(
        || {
            let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../../../me-id");
            let sdk = workspace.join("didme");
            if sdk.join("vectors/did-core-transport.json").is_file() {
                sdk
            } else {
                workspace.join("protos")
            }
        },
        std::path::PathBuf::from,
    );
    let data = std::fs::read(source.join("vectors/did-core-transport.json"))
        .map_err(|_| FixtureError::Read)?;
    let fixture: TransportVector =
        serde_json::from_slice(&data).map_err(|_| FixtureError::Shape)?;
    let envelopes = fixture
        .envelopes
        .iter()
        .map(|entry| {
            let bytes = STANDARD
                .decode(&entry.wire)
                .map_err(|_| FixtureError::Envelope)?;
            CoreEnvelope::decode_from_slice(&bytes).map_err(|_| FixtureError::Envelope)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let genesis_history = envelopes.get(..1).ok_or(FixtureError::Shape)?;
    let genesis = verify_core_history(&fixture.did, genesis_history)?;
    let before = genesis.mandate_policy()?;
    assert!(before.threshold > 0);
    let rotation_history = envelopes.get(..2).ok_or(FixtureError::Shape)?;
    let rotated = verify_core_history(&fixture.did, rotation_history)?;
    let after = rotated.mandate_policy()?;
    assert_ne!(before.status_key.multikey, after.status_key.multikey);
    assert_ne!(genesis.envelope().cid, rotated.envelope().cid);
    let terminal = verify_core_history(&fixture.did, &envelopes)?;
    assert!(terminal.is_terminal());
    assert!(terminal.mandate_policy().is_err());

    let mut invalid = envelopes.clone();
    invalid
        .get_mut(1)
        .ok_or(FixtureError::Shape)?
        .attestations
        .clear();
    assert_eq!(
        verify_core_history(&fixture.did, &invalid)
            .err()
            .map(|error| error.reason),
        Some(CoreHistoryErrorReason::Attestation)
    );
    assert!(verify_core_history("did:me:me1072e0a7myhee5da50wt3tu2a9sds44xv", &envelopes).is_err());
    Ok(())
}
