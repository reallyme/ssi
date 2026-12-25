// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(test)]

//! Cross-implementation conformance from SSI's core verifier to Mandate status.

use std::cell::Cell;

use buffa::Message as _;
use didme::mandate::status::{
    CheckpointFence, StatusExpectation, StatusKey, StatusKeys, StatusObserver,
    verify_checkpoint_membership,
};
use didme::mandate::{
    Assurance, AuthenticatedStatus, Grant, IssuanceKey, IssuancePolicy, MandateAlgorithm,
    MandateTrust, VerificationPolicy, verify_mandate_chain,
};
use didme::proto::meid::mandate::v1::MandateChain as SdkChain;
use didme::{Error, ErrorReason};
use reallyme_codec::cbor::CborValue;
use reallyme_codec::{base64::base64_to_bytes, base64url::base64url_to_bytes};
use reallyme_did_core::{DidMandatePolicy, verify_core_history};
use reallyme_ssi_proto::generated::proto::meid::did::v1::CoreEnvelope;
use reallyme_ssi_proto::{GuardedBytes, GuardedJsonString};
use relay::MandateChain;
use serde::Deserialize;

pub mod relay {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mandate/meid.mandate.v1.mod.rs"
    ));
}

#[derive(Deserialize)]
struct Vector {
    wire: String,
    issuer: Issuer,
    clock: u64,
    checkpoints: Checkpoints,
}

#[derive(Deserialize)]
struct Issuer {
    did: String,
    genesis_wire: String,
}

#[derive(Deserialize)]
struct Checkpoints {
    active: Checkpoint,
    withdrawn: Checkpoint,
}

#[derive(Deserialize)]
struct Checkpoint {
    checkpoint: String,
    memberships: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    cid: String,
    cbor: String,
}

struct Trust<'a> {
    issuer: &'a str,
    enrollment: &'a str,
    keys: Vec<IssuanceKey<'a>>,
    policy: DidMandatePolicy<'a>,
    current: &'a Checkpoint,
    pinned_epoch: &'a Cell<u64>,
}

impl StatusObserver for Trust<'_> {
    fn observe(&self, fence: &CheckpointFence<'_>) -> Result<(), Error> {
        if fence.epoch < self.pinned_epoch.get() {
            return Err(ErrorReason::MandateEvidenceUnavailable.into());
        }
        self.pinned_epoch.set(fence.epoch);
        Ok(())
    }
}

impl MandateTrust for Trust<'_> {
    fn root_issuance(&self, root: &Grant<'_>) -> Result<IssuancePolicy<'_>, Error> {
        let CborValue::Map(context) = root.issuer_context() else {
            return Err(ErrorReason::MandateDenied.into());
        };
        let CborValue::Map(principal) = root.principal() else {
            return Err(ErrorReason::MandateDenied.into());
        };
        let present = context.iter().any(|(k, v)| {
            k == "enrollment" && matches!(v, CborValue::String(s) if s == self.enrollment)
        });
        let principal_matches = principal
            .iter()
            .any(|(k, v)| k == "id" && matches!(v, CborValue::String(s) if s == self.issuer));
        if root.issuer_id() != self.issuer || !present || !principal_matches {
            return Err(ErrorReason::MandateDenied.into());
        }
        Ok(IssuancePolicy {
            keys: &self.keys,
            threshold: self.policy.threshold,
            required_algorithms: &[],
        })
    }

    fn identity(&self, _: &Grant<'_>, _: Option<&Grant<'_>>) -> Result<Assurance, Error> {
        // The reference vector uses one enrolled PQ issuer and key recipients.
        Ok(Assurance::PostQuantum)
    }

    fn check_current_enrollment(&self, root: &Grant<'_>, _: &str, _: u64) -> Result<u64, Error> {
        self.root_issuance(root).map(|_| root.expiry())
    }

    fn authenticated_status(
        &self,
        grant: &Grant<'_>,
        cid: &str,
        now: u64,
    ) -> Result<AuthenticatedStatus, Error> {
        let row = self
            .current
            .memberships
            .iter()
            .find(|row| row.cid == cid)
            .ok_or(ErrorReason::MandateEvidenceUnavailable)?;
        let checkpoint = base64url_to_bytes(&self.current.checkpoint)
            .map_err(|_| ErrorReason::InvalidCanonicalCbor)?;
        let proof = base64url_to_bytes(&row.cbor).map_err(|_| ErrorReason::InvalidCanonicalCbor)?;
        let commitment = self
            .policy
            .commitment_key
            .ok_or(ErrorReason::MandateEvidenceUnavailable)?;
        verify_checkpoint_membership(
            &checkpoint,
            &proof,
            &StatusKeys {
                lattice: StatusKey {
                    algorithm: self.policy.status_key.algorithm.parse()?,
                    multikey: self.policy.status_key.multikey,
                },
                stateless: StatusKey {
                    algorithm: commitment.algorithm.parse()?,
                    multikey: commitment.multikey,
                },
            },
            &StatusExpectation {
                authority: self.policy.status_authority,
                audience: grant.audience(),
                cid,
                grant_expiry: grant.expiry(),
                now,
                max_age: 60,
                clock_skew: 0,
            },
            self,
        )
    }
}

#[test]
fn ssi_preserves_co_parent_and_sparse_status_transport() {
    use didme::proto::meid::mandate::v1::{
        RetirementProofEnvelope, SignedMandateEnvelope, SmtNonRevocationProofEnvelope,
        StatusBundleEnvelope,
    };
    // Protobuf carries these bytes unchanged. The Mandate verifier authenticates
    // the individual envelopes and proofs before applying either extension.
    let chain = SdkChain {
        envelopes: vec![SignedMandateEnvelope {
            cid: "primary-fixture".into(),
            canonical_cbor: vec![0xa0],
        }],
        co_parent_envelopes: vec![SignedMandateEnvelope {
            cid: "co-parent-fixture".into(),
            canonical_cbor: vec![0x80],
        }],
        status_bundle: Some(StatusBundleEnvelope {
            canonical_cbor: vec![0xa0],
        })
        .into(),
        retirement_proof: Some(RetirementProofEnvelope {
            canonical_cbor: vec![0x80],
        })
        .into(),
        initial_mandate_cose: vec![vec![0xd2, 0x80]],
        non_revocation_proofs: vec![SmtNonRevocationProofEnvelope {
            mandate_cid: "co-parent-fixture".into(),
            root: vec![1; 64],
            depth: 512,
            bitmap: vec![0; 64],
            siblings: Vec::new(),
            canonical_cbor: Vec::new(),
        }],
    };
    let bytes = chain.encode_to_vec();
    let ssi = MandateChain::decode_from_slice(&bytes).unwrap();
    let wire = ssi.encode_to_vec();
    assert_eq!(wire, bytes);
    let relayed = SdkChain::decode_from_slice(&wire).unwrap();
    assert_eq!(relayed.encode_to_vec(), bytes);
    assert_eq!(relayed, chain);
}

#[test]
fn ssi_round_trips_salted_audience_proofs() {
    use didme::mandate::{
        AudienceProof, AudienceScope, build_audience_merkle_tree, verify_audience_proof,
    };
    use didme::proto::meid::mandate::v1::AudienceInclusionProof as SdkAudienceProof;
    use relay::AudienceInclusionProof;

    let audience = "https://procurement.example";
    let (scope, _, proofs) =
        build_audience_merkle_tree(&[("https://other.example", [11; 32]), (audience, [23; 32])])
            .unwrap();
    let AudienceScope::Merkle { root, size } = scope else {
        panic!("an audience tree must supply its Merkle root");
    };
    let proof = &proofs[1];
    let wire = SdkAudienceProof {
        index: proof.index,
        path: proof.path.iter().map(|hash| hash.to_vec()).collect(),
        salt: proof.salt.to_vec(),
    }
    .encode_to_vec();
    let relayed = AudienceInclusionProof::decode_from_slice(&wire).unwrap();
    assert_eq!(relayed.salt.as_ref(), &proof.salt);
    assert_eq!(relayed.encode_to_vec(), wire);
    let returned = SdkAudienceProof::decode_from_slice(&relayed.encode_to_vec()).unwrap();
    let mut checked = AudienceProof {
        index: returned.index,
        path: returned
            .path
            .iter()
            .map(|hash| hash.as_slice().try_into().unwrap())
            .collect(),
        salt: returned.salt.as_slice().try_into().unwrap(),
    };
    assert!(verify_audience_proof(audience, &checked, &root, size));
    checked.salt = [0; 32];
    assert!(!verify_audience_proof(audience, &checked, &root, size));
}

#[test]
fn ssi_authenticates_sdk_issuer_and_mandate_bytes_then_fences_withdrawal() {
    let root = std::path::PathBuf::from(std::env::var_os("DIDME_PROTO_ROOT").unwrap());
    let vector: Vector = serde_json::from_slice(
        &std::fs::read(root.join("vectors/mandate-transport.json")).unwrap(),
    )
    .unwrap();
    let genesis =
        CoreEnvelope::decode_from_slice(&base64_to_bytes(&vector.issuer.genesis_wire).unwrap())
            .unwrap();
    let issuer_history = [genesis];
    let head = verify_core_history(&vector.issuer.did, &issuer_history).unwrap();
    let did_policy = head.mandate_policy().unwrap();
    let keys = did_policy
        .issuance
        .iter()
        .map(|key| IssuanceKey {
            selector: key.id,
            algorithm: key.algorithm.parse().unwrap(),
            multikey: key.multikey,
        })
        .collect();

    let bytes = base64_to_bytes(&vector.wire).unwrap();
    let transported = MandateChain::decode_from_slice(&bytes).unwrap();
    let relayed = transported.encode_to_vec();
    assert_eq!(relayed, bytes);
    let chain = SdkChain::decode_from_slice(&relayed).unwrap();
    assert_eq!(chain.encode_to_vec(), bytes);

    let assurance = [Assurance::PostQuantum];
    let invocation = [MandateAlgorithm::MlDsa87];
    let expected = VerificationPolicy {
        now: vector.clock,
        expected_audience: "https://procurement.example",
        expected_leaf_cid: &chain.envelopes.last().unwrap().cid,
        identity: &assurance,
        issuance: &assurance,
        status: &assurance,
        invocation_algorithms: &invocation,
        allow_classical_status: false,
        allow_single_family_status: false,
        max_status_age: 60,
        clock_skew: 0,
        allow_offline_optimistic: false,
    };
    let pinned_epoch = Cell::new(0);
    let mut trust = Trust {
        issuer: &vector.issuer.did,
        enrollment: head.envelope().cid.as_ref(),
        keys,
        policy: did_policy,
        current: &vector.checkpoints.active,
        pinned_epoch: &pinned_epoch,
    };
    assert!(verify_mandate_chain(&chain, &expected, &trust).is_ok());
    trust.current = &vector.checkpoints.withdrawn;
    assert_eq!(
        verify_mandate_chain(&chain, &expected, &trust)
            .err()
            .unwrap()
            .reason,
        ErrorReason::MandateWithdrawn
    );
    trust.current = &vector.checkpoints.active;
    assert_eq!(
        verify_mandate_chain(&chain, &expected, &trust)
            .err()
            .unwrap()
            .reason,
        ErrorReason::MandateEvidenceUnavailable
    );
}
