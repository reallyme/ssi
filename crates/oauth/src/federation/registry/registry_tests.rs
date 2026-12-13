// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used)]

use std::sync::Mutex;

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    FederationKeyRotationPhase, RotateFederationKeys,
};
use reallyme_ssi_proto::GuardedBytes;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::super::validate_trust_chain::tests::{statement, TestKey};
use super::{
    Error, FederationRegistry, FederationRegistryState, FederationRegistryStore,
    FederationRegistryStoreError, PublishFederationEntityConfiguration,
    PublishedFederationEntityConfiguration, RegisterFederationSubordinate,
    RemoveFederationSubordinate,
};

const OWNER: &str = "https://authority.example/federation";
const MEMBER: &str = "https://member.example";
const NOW: f64 = 1_800_000_100.0;
const AFTER_OVERLAP: f64 = 1_800_000_260.0;

#[derive(Default)]
struct FixtureStore(Mutex<Option<FederationRegistryState>>);

impl FederationRegistryStore for FixtureStore {
    fn load(
        &self,
        _: &str,
    ) -> Result<Option<FederationRegistryState>, FederationRegistryStoreError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn compare_and_swap(
        &self,
        expected_revision: u64,
        replacement: FederationRegistryState,
    ) -> Result<bool, FederationRegistryStoreError> {
        let mut state = self.0.lock().unwrap();
        if state.as_ref().map_or(0, |record| record.revision) != expected_revision {
            return Ok(false);
        }
        *state = Some(replacement);
        Ok(true)
    }
}

fn root_config(issuer: &TestKey, jwks: Value, iat: u64, exp: u64) -> GuardedBytes {
    statement(
        issuer,
        json!({"iss": OWNER, "sub": OWNER, "jwks": jwks, "iat": iat, "exp": exp}),
    )
}

fn enrolled_keys(key: &TestKey) -> Vec<u8> {
    serde_json::to_vec(&key.jwks()).unwrap()
}

fn initial_publication(root: &TestKey) -> PublishFederationEntityConfiguration {
    PublishFederationEntityConfiguration::default().with_entity_configuration_jwt(root_config(
        root,
        root.jwks(),
        1_800_000_000,
        1_800_000_210,
    ))
}

fn child_registration(root: &TestKey, child: &TestKey) -> RegisterFederationSubordinate {
    let configuration = statement(
        child,
        json!({"iss": MEMBER, "sub": MEMBER, "jwks": child.jwks(), "authority_hints": [OWNER]}),
    );
    let endorsement = statement(
        root,
        json!({"iss": OWNER, "sub": MEMBER, "jwks": child.jwks()}),
    );
    RegisterFederationSubordinate::default()
        .with_expected_revision(1)
        .with_subordinate_configuration_jwt(configuration)
        .with_subordinate_statement_jwt(endorsement)
}

#[test]
fn publishing_serves_the_exact_signed_configuration_and_uses_the_expected_revision() {
    let owner = TestKey::new("owner", 11);
    let store = FixtureStore::default();
    let registry = FederationRegistry::new(OWNER, &enrolled_keys(&owner), &store).unwrap();
    let command = initial_publication(&owner);
    let published = registry
        .publish_entity_configuration(&command, NOW)
        .unwrap();

    assert_eq!(published.registry_revision, 1);
    assert_eq!(
        published.configuration_endpoint.as_ref(),
        "https://authority.example/federation/.well-known/openid-federation"
    );
    assert_eq!(
        published.entity_configuration_jwt,
        command.entity_configuration_jwt
    );
    assert_eq!(
        registry.get_published_entity_configuration(NOW).unwrap(),
        published
    );
    assert!(matches!(
        registry.publish_entity_configuration(&command, NOW),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        registry.get_published_entity_configuration(AFTER_OVERLAP),
        Err(Error::Expired)
    ));
}

#[test]
fn publication_rejects_unpinned_keys_and_round_trips_the_generated_contract() {
    let owner = TestKey::new("owner", 21);
    let imposter = TestKey::new("owner", 22);
    let store = FixtureStore::default();
    let registry = FederationRegistry::new(OWNER, &enrolled_keys(&owner), &store).unwrap();
    assert!(matches!(
        registry.publish_entity_configuration(&initial_publication(&imposter), NOW),
        Err(Error::StatementBinding)
    ));

    let wire = Zeroizing::new(initial_publication(&owner).encode_to_vec());
    let generated = PublishFederationEntityConfiguration::decode(&mut wire.as_slice()).unwrap();
    let published = registry
        .publish_entity_configuration(&generated, NOW)
        .unwrap();
    let result_wire = Zeroizing::new(published.encode_to_vec());
    assert_eq!(
        PublishedFederationEntityConfiguration::decode(&mut result_wire.as_slice()).unwrap(),
        published
    );
}

#[test]
fn registered_child_is_served_only_after_signed_enrollment_and_stops_after_removal() {
    let owner = TestKey::new("owner", 31);
    let child = TestKey::new("child", 32);
    let substituted = TestKey::new("child", 33);
    let store = FixtureStore::default();
    let registry = FederationRegistry::new(OWNER, &enrolled_keys(&owner), &store).unwrap();
    registry
        .publish_entity_configuration(&initial_publication(&owner), NOW)
        .unwrap();

    let registration = child_registration(&owner, &child);
    assert!(matches!(
        registry.register_subordinate(&registration, &enrolled_keys(&substituted), NOW),
        Err(Error::StatementBinding)
    ));
    let enrolled = registry
        .register_subordinate(&registration, &enrolled_keys(&child), NOW)
        .unwrap();
    assert_eq!(
        enrolled.subordinate_statement_jwt,
        registration.subordinate_statement_jwt
    );
    assert_eq!(registry.get_subordinate(MEMBER, NOW).unwrap(), enrolled);

    let removal = RemoveFederationSubordinate::default()
        .with_expected_revision(2)
        .with_subordinate_entity_id(MEMBER);
    assert!(matches!(
        registry.remove_subordinate(&removal.clone().with_expected_revision(1)),
        Err(Error::Conflict)
    ));
    assert_eq!(registry.remove_subordinate(&removal).unwrap(), enrolled);
    assert!(matches!(
        registry.get_subordinate(MEMBER, NOW),
        Err(Error::NotFound)
    ));
    assert_eq!(
        registry
            .get_published_entity_configuration(NOW)
            .unwrap()
            .registry_revision,
        3
    );
}

#[test]
fn subordinate_mutations_and_receipts_round_trip_through_protobuf() {
    let owner = TestKey::new("owner", 41);
    let child = TestKey::new("child", 42);
    let store = FixtureStore::default();
    let registry = FederationRegistry::new(OWNER, &enrolled_keys(&owner), &store).unwrap();
    registry
        .publish_entity_configuration(&initial_publication(&owner), NOW)
        .unwrap();
    let encoded_registry_request =
        Zeroizing::new(child_registration(&owner, &child).encode_to_vec());
    let decoded =
        RegisterFederationSubordinate::decode(&mut encoded_registry_request.as_slice()).unwrap();
    let added = registry
        .register_subordinate(&decoded, &enrolled_keys(&child), NOW)
        .unwrap();
    let removal = RemoveFederationSubordinate::default()
        .with_expected_revision(2)
        .with_subordinate_entity_id(MEMBER);
    let encoded = Zeroizing::new(removal.encode_to_vec());
    let decoded = RemoveFederationSubordinate::decode(&mut encoded.as_slice()).unwrap();
    assert_eq!(registry.remove_subordinate(&decoded).unwrap(), added);
}

#[test]
fn rotates_with_distinct_key_proof_and_retires_only_after_old_statements_expire() {
    let owner = TestKey::new("owner", 51);
    let successor = TestKey::new("successor", 52);
    let store = FixtureStore::default();
    let registry = FederationRegistry::new(OWNER, &enrolled_keys(&owner), &store).unwrap();
    registry
        .publish_entity_configuration(&initial_publication(&owner), NOW)
        .unwrap();

    let mut keys = owner
        .jwks()
        .get("keys")
        .and_then(Value::as_array)
        .unwrap()
        .clone();
    keys.extend(
        successor
            .jwks()
            .get("keys")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .cloned(),
    );
    let combined = json!({"keys": keys});
    let rotation = RotateFederationKeys::default()
        .with_expected_revision(1)
        .with_phase(FederationKeyRotationPhase::Announce)
        .with_replacement_configuration_jwt(root_config(
            &owner,
            combined.clone(),
            1_800_000_001,
            1_800_000_250,
        ))
        .with_successor_proof_jwt(root_config(
            &successor,
            combined,
            1_800_000_001,
            1_800_000_250,
        ));
    let wrong_witness = rotation
        .clone()
        .with_successor_proof_jwt(rotation.replacement_configuration_jwt.clone());
    assert!(matches!(
        registry.rotate_keys(&wrong_witness, NOW),
        Err(Error::Statement(_))
    ));
    let wire = Zeroizing::new(rotation.encode_to_vec());
    let decoded = RotateFederationKeys::decode(&mut wire.as_slice()).unwrap();
    let overlap = registry.rotate_keys(&decoded, NOW).unwrap();
    assert_eq!(overlap.registry_revision, 2);

    let early = RotateFederationKeys::default()
        .with_expected_revision(2)
        .with_phase(FederationKeyRotationPhase::Retire)
        .with_replacement_configuration_jwt(root_config(
            &successor,
            successor.jwks(),
            1_800_000_002,
            1_800_000_350,
        ));
    assert!(matches!(
        registry.rotate_keys(&early, NOW),
        Err(Error::KeyTransition)
    ));
    let retirement = early.with_replacement_configuration_jwt(root_config(
        &successor,
        successor.jwks(),
        1_800_000_259,
        1_800_000_350,
    ));
    let published = registry.rotate_keys(&retirement, AFTER_OVERLAP).unwrap();
    assert_eq!(published.registry_revision, 3);
    assert_eq!(
        published.entity_configuration_jwt,
        retirement.replacement_configuration_jwt
    );
}
