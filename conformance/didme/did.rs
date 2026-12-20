// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared protobuf release fixtures verified by SSI.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use buffa::Message;
use didme::proto::meid::did::v1::CoreEnvelope as SdkCoreEnvelope;
use didme::{core_signing_input, verify_did};
use reallyme_did_core::{
    CoreHistoryError, CoreHistoryErrorReason, core_signature_input, genesis_binding_from_core,
    verify_core_history,
};
use reallyme_ssi_proto::generated::proto::meid::did::v1::CoreEnvelope;
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
struct TransportVector {
    did: String,
    envelopes: Vec<EncodedEnvelope>,
}

#[derive(Deserialize)]
struct EncodedEnvelope {
    wire: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeCoreVector {
    did: String,
    genesis_binding_cbor: String,
    signing_domain: String,
    cores: Vec<RawCore>,
}

#[derive(Deserialize)]
struct RawCore {
    cbor: String,
    cid: String,
}

#[derive(Debug, thiserror::Error)]
enum FixtureError {
    #[error("didme SDK checkout was not configured")]
    SdkCheckout,
    #[error("transport vector could not be read")]
    Read,
    #[error("transport vector is malformed")]
    Shape,
    #[error("transport vector contains an invalid protobuf envelope")]
    Envelope,
    #[error(transparent)]
    Sdk(#[from] didme::Error),
    #[error(transparent)]
    Verify(#[from] CoreHistoryError),
}

#[test]
fn shared_v1_wire_rotates_and_closes_authenticated_mandate_roles() -> Result<(), FixtureError> {
    let source = std::env::var_os("DIDME_PROTO_ROOT")
        .map(PathBuf::from)
        .ok_or(FixtureError::SdkCheckout)?;
    let data = std::fs::read(source.join("vectors/did-core-transport.json"))
        .map_err(|_| FixtureError::Read)?;
    let fixture: TransportVector =
        serde_json::from_slice(&data).map_err(|_| FixtureError::Shape)?;
    let native_data = std::fs::read(source.join("vectors/v1/did-core-chain.json"))
        .map_err(|_| FixtureError::Read)?;
    let native: NativeCoreVector =
        serde_json::from_slice(&native_data).map_err(|_| FixtureError::Shape)?;
    let (envelopes, sdk_envelopes): (Vec<_>, Vec<_>) = fixture
        .envelopes
        .iter()
        .map(|entry| {
            let bytes = STANDARD
                .decode(&entry.wire)
                .map_err(|_| FixtureError::Envelope)?;
            let envelope =
                CoreEnvelope::decode_from_slice(&bytes).map_err(|_| FixtureError::Envelope)?;
            let relayed = envelope
                .try_encode_to_vec()
                .map_err(|_| FixtureError::Envelope)?;
            assert_eq!(relayed, bytes);
            let sdk_envelope =
                SdkCoreEnvelope::decode_from_slice(&relayed).map_err(|_| FixtureError::Envelope)?;
            assert_eq!(
                sdk_envelope
                    .try_encode_to_vec()
                    .map_err(|_| FixtureError::Envelope)?,
                bytes
            );
            Ok((envelope, sdk_envelope))
        })
        .collect::<Result<Vec<_>, FixtureError>>()?
        .into_iter()
        .unzip();
    assert_eq!(fixture.did, native.did);
    assert_eq!(native.signing_domain, "did:me:v1:core");
    assert_eq!(envelopes.len(), native.cores.len());
    let binding = URL_SAFE_NO_PAD
        .decode(&native.genesis_binding_cbor)
        .map_err(|_| FixtureError::Shape)?;
    let first = envelopes.first().ok_or(FixtureError::Shape)?;
    let decoded =
        codec_cbor::decode_dag_cbor(&first.core_cbor).map_err(|_| FixtureError::Envelope)?;
    assert_eq!(
        genesis_binding_from_core(&decoded).map_err(|_| FixtureError::Envelope)?,
        binding
    );
    for (envelope, signed) in envelopes.iter().zip(&native.cores) {
        let cbor = URL_SAFE_NO_PAD
            .decode(&signed.cbor)
            .map_err(|_| FixtureError::Shape)?;
        assert_eq!(envelope.core_cbor, cbor);
        assert_eq!(envelope.cid, signed.cid);
        let signing_input = core_signature_input(&cbor).map_err(|_| FixtureError::Envelope)?;
        assert_eq!(
            signing_input,
            [b"did:me:v1:core\0".as_slice(), &cbor].concat()
        );
        assert_eq!(core_signing_input(&cbor)?.as_slice(), signing_input);
    }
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
    let sdk_terminal = verify_did(
        fixture.did.parse()?,
        &sdk_envelopes,
        Some(rotated.envelope().cid.as_ref()),
    )?;
    assert!(sdk_terminal.is_deactivated());
    assert_eq!(sdk_terminal.cid(), Some(terminal.envelope().cid.as_ref()));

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

#[test]
fn shared_v1_rejects_agreement_method_in_update_policy() -> Result<(), FixtureError> {
    #[derive(Deserialize)]
    struct AgreementUpdateVector {
        did: String,
        genesis: String,
    }

    let source = std::env::var_os("DIDME_PROTO_ROOT")
        .map(PathBuf::from)
        .ok_or(FixtureError::SdkCheckout)?;
    let bytes = std::fs::read(source.join("vectors/did-agreement-update-method.json"))
        .map_err(|_| FixtureError::Read)?;
    let fixture: AgreementUpdateVector =
        serde_json::from_slice(&bytes).map_err(|_| FixtureError::Shape)?;
    let bytes = STANDARD
        .decode(&fixture.genesis)
        .map_err(|_| FixtureError::Envelope)?;
    let genesis = CoreEnvelope::decode_from_slice(&bytes).map_err(|_| FixtureError::Envelope)?;
    assert_eq!(
        verify_core_history(&fixture.did, &[genesis])
            .err()
            .map(|error| error.reason),
        Some(CoreHistoryErrorReason::Policy)
    );
    Ok(())
}
