// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    FederationRegistryState, FederationSigningJwkSet, PublishFederationEntityConfiguration,
    PublishedFederationEntityConfiguration, RegisterFederationSubordinate,
    RegisteredFederationSubordinate, RemoveFederationSubordinate,
};
use thiserror::Error;

use crate::validation::MAX_JSON_BYTES;
use crate::OauthError;

use super::validate_trust_chain::{parse_anchor_keys, valid_numeric_date, Statement};
use super::{configuration_endpoint, validate_entity_identifier};

mod rotate_keys;

const MAX_SUBORDINATES: usize = 256;
const MAX_REGISTRY_BYTES: usize = 8 * 1024 * 1024;

/// Failure at the trusted durable storage boundary.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum FederationRegistryStoreError {
    /// The storage backend could not establish the transaction outcome.
    #[error("federation registry storage unavailable")]
    Unavailable,
    /// Persisted data could not be read under the configured storage contract.
    #[error("invalid federation registry storage record")]
    InvalidRecord,
}

/// Durable storage for the configuration and subordinate records of one authority.
///
/// Compare-and-swap must atomically replace the whole record if the current
/// revision equals the expected value. Revision zero identifies an absent
/// record. Use a shared transaction across all application replicas.
pub trait FederationRegistryStore {
    /// Read the current exact snapshot for the requested authority.
    fn load(
        &self,
        entity_id: &str,
    ) -> core::result::Result<Option<FederationRegistryState>, FederationRegistryStoreError>;

    /// Commit the replacement or return false when the expected revision changed.
    fn compare_and_swap(
        &self,
        expected_revision: u64,
        replacement: FederationRegistryState,
    ) -> core::result::Result<bool, FederationRegistryStoreError>;
}

/// Failure to read or update the authority's published Federation state.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FederationRegistryError {
    /// The caller's expected revision does not match the current revision.
    #[error("federation registry revision conflict")]
    Conflict,
    /// The entity configuration or subordinate is absent.
    #[error("federation registry entity absent")]
    NotFound,
    /// A subordinate with the requested identity is already registered.
    #[error("federation subordinate already registered")]
    AlreadyRegistered,
    /// The supplied statement has invalid bindings or signing authority.
    #[error("invalid federation registry statement binding")]
    StatementBinding,
    /// The input did not pass the Federation statement and signature profile.
    #[error(transparent)]
    Statement(#[from] OauthError),
    /// The current configuration no longer covers the observation time.
    #[error("federation authority configuration expired")]
    Expired,
    /// The proposed publication exceeds the registry's admitted limits.
    #[error("federation registry capacity exceeded")]
    ResourceLimit,
    /// The requested key transition is not authorized by the current state.
    #[error("invalid federation registry key transition")]
    KeyTransition,
    /// The configured storage backend could not validate or commit the record.
    #[error(transparent)]
    Store(#[from] FederationRegistryStoreError),
}

type Result<T> = core::result::Result<T, FederationRegistryError>;
type Error = FederationRegistryError;

/// Trusted administrative handle for a single OpenID Federation entity.
///
/// Application code must authenticate administrators before granting access to
/// this handle. The initial key set comes from the deployment's trusted
/// enrollment. Later changes are authorized by the current published keys.
pub struct FederationRegistry<'a> {
    authority_id: &'a str,
    bootstrap_keys: FederationSigningJwkSet,
    store: &'a dyn FederationRegistryStore,
}

impl<'a> FederationRegistry<'a> {
    /// Configure the authority and its bootstrap signing roots.
    pub fn new(
        authority_id: &'a str,
        bootstrap_jwks_json: &[u8],
        store: &'a dyn FederationRegistryStore,
    ) -> Result<Self> {
        validate_entity_identifier(authority_id)?;
        Ok(Self {
            authority_id,
            bootstrap_keys: parse_anchor_keys(bootstrap_jwks_json)?,
            store,
        })
    }

    /// Publish an authenticated entity configuration at the well-known endpoint.
    ///
    /// Normal publication retains the existing key set. The dedicated rotation
    /// operation handles changes to the published key authority.
    pub fn publish_entity_configuration(
        &self,
        command: &PublishFederationEntityConfiguration,
        evaluated_at: f64,
    ) -> Result<PublishedFederationEntityConfiguration> {
        let mut next = self.snapshot(command.expected_revision)?;
        let updated =
            self.self_statement(command.entity_configuration_jwt.as_slice(), evaluated_at)?;
        if next.revision != 0 && updated.claims.iat <= next.configuration_issued_at {
            return Err(Error::Conflict);
        }
        if next.revision == 0 {
            if !equal_key_sets(updated.keys()?, &self.bootstrap_keys) {
                return Err(Error::StatementBinding);
            }
            updated.verify(&self.bootstrap_keys, Some(updated.keys()?))?;
        } else {
            // Signature verification needs the stored public keys even if
            // the prior configuration expired before its replacement arrived.
            let previous = self.previous_statement(&next)?;
            if !equal_key_sets(updated.keys()?, previous.keys()?) {
                return Err(Error::KeyTransition);
            }
            if let Some(overlap) = next.active_key_overlap.as_option() {
                // Once announced, only the successor may refresh the overlap
                // so no new old-key configuration outlives the cutoff.
                let successor = parse_anchor_keys(overlap.successor_jwks_json.as_slice())?;
                updated.verify(&successor, Some(updated.keys()?))?;
            } else {
                updated.verify(previous.keys()?, Some(updated.keys()?))?;
            }
        }
        next.entity_configuration_jwt = command.entity_configuration_jwt.clone();
        next.configuration_issued_at = updated.claims.iat;
        next.configuration_expires_at = updated.claims.exp;
        let snapshot = self.commit(command.expected_revision, next)?;
        self.publication(&snapshot, evaluated_at)
    }

    /// Return the published bytes and their exact authorized endpoint.
    ///
    /// The HTTP adapter uses the Federation entity-statement media type.
    pub fn get_published_entity_configuration(
        &self,
        evaluated_at: f64,
    ) -> Result<PublishedFederationEntityConfiguration> {
        let snapshot = self.existing()?;
        self.publication(&snapshot, evaluated_at)
    }

    /// Atomically register the exact signed statement for an enrolled subordinate.
    ///
    /// The administrator pins the subordinate's enrollment keys independently
    /// of the candidate configuration. The endorsement must authenticate with
    /// the currently published authority keys and cover those same child keys.
    pub fn register_subordinate(
        &self,
        command: &RegisterFederationSubordinate,
        enrolled_subordinate_jwks_json: &[u8],
        evaluated_at: f64,
    ) -> Result<RegisteredFederationSubordinate> {
        let mut snapshot = self.snapshot(command.expected_revision)?;
        let authority = self.current_statement(&snapshot, evaluated_at)?;
        let child = Statement::parse(
            command.subordinate_configuration_jwt.as_slice(),
            evaluated_at,
        )?;
        let endorsement =
            Statement::parse(command.subordinate_statement_jwt.as_slice(), evaluated_at)?;
        let id = child.claims.iss.as_ref();
        if id == self.authority_id
            || child.claims.sub.as_ref() != id
            || !child
                .claims
                .authority_hints
                .iter()
                .any(|hint| hint.as_ref() == self.authority_id)
            || endorsement.claims.iss.as_ref() != self.authority_id
            || endorsement.claims.sub.as_ref() != id
            || endorsement.claims.exp > authority.claims.exp
            || !equal_key_sets(child.keys()?, endorsement.keys()?)
        {
            return Err(Error::StatementBinding);
        }
        let enrolled = parse_anchor_keys(enrolled_subordinate_jwks_json)?;
        if !equal_key_sets(child.keys()?, &enrolled) {
            return Err(Error::StatementBinding);
        }
        child.verify(&enrolled, Some(endorsement.keys()?))?;
        if let Some(overlap) = snapshot.active_key_overlap.as_option() {
            if endorsement.claims.exp > overlap.retire_not_before {
                let successor = parse_anchor_keys(overlap.successor_jwks_json.as_slice())?;
                endorsement.verify(&successor, Some(authority.keys()?))?;
            } else {
                endorsement.verify(authority.keys()?, None)?;
            }
        } else {
            endorsement.verify(authority.keys()?, None)?;
        }
        if snapshot
            .subordinates
            .iter()
            .any(|entry| entry.entity_id.as_ref() == id)
        {
            return Err(Error::AlreadyRegistered);
        }
        let record = RegisteredFederationSubordinate::default()
            .with_entity_id(id)
            .with_subordinate_statement_jwt(command.subordinate_statement_jwt.clone())
            .with_expires_at(endorsement.claims.exp);
        snapshot.subordinates.push(record.clone());
        self.commit(command.expected_revision, snapshot)?;
        Ok(record)
    }

    /// Remove membership from the current registry and stop serving its statement.
    ///
    /// Clients holding a previously issued statement still evaluate its signed
    /// expiry. A removal never rewrites an already issued JWT.
    pub fn remove_subordinate(
        &self,
        command: &RemoveFederationSubordinate,
    ) -> Result<RegisteredFederationSubordinate> {
        let mut snapshot = self.snapshot(command.expected_revision)?;
        validate_entity_identifier(command.subordinate_entity_id.as_ref())?;
        let removed = snapshot
            .subordinates
            .iter()
            .find(|entry| entry.entity_id == command.subordinate_entity_id)
            .cloned()
            .ok_or(Error::NotFound)?;
        let retained = snapshot
            .subordinates
            .iter()
            .filter(|entry| entry.entity_id != command.subordinate_entity_id)
            .cloned()
            .collect::<Vec<_>>();
        snapshot = snapshot.with_subordinates(retained);
        self.commit(command.expected_revision, snapshot)?;
        Ok(removed)
    }

    /// Read the exact current endorsement for one direct subordinate.
    pub fn get_subordinate(
        &self,
        entity_id: &str,
        evaluated_at: f64,
    ) -> Result<RegisteredFederationSubordinate> {
        validate_entity_identifier(entity_id)?;
        let snapshot = self.existing()?;
        self.current_statement(&snapshot, evaluated_at)?;
        snapshot
            .subordinates
            .iter()
            .find(|entry| entry.entity_id.as_ref() == entity_id && entry.expires_at > evaluated_at)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn existing(&self) -> Result<FederationRegistryState> {
        let record = self.store.load(self.authority_id)?.ok_or(Error::NotFound)?;
        validate_persisted_state(self.authority_id, &record)?;
        Ok(record)
    }

    fn snapshot(&self, expected_revision: u64) -> Result<FederationRegistryState> {
        let record = self.store.load(self.authority_id)?;
        if record.as_ref().map_or(0, |record| record.revision) != expected_revision {
            return Err(Error::Conflict);
        }
        match record {
            Some(record) => {
                validate_persisted_state(self.authority_id, &record)?;
                Ok(record)
            }
            None => Ok(FederationRegistryState::default().with_entity_id(self.authority_id)),
        }
    }

    fn commit(
        &self,
        expected: u64,
        mut next: FederationRegistryState,
    ) -> Result<FederationRegistryState> {
        next.revision = expected.checked_add(1).ok_or(Error::ResourceLimit)?;
        enforce_budget(&next)?;
        if !self.store.compare_and_swap(expected, next.clone())? {
            return Err(Error::Conflict);
        }
        Ok(next)
    }

    fn self_statement<'s>(&self, jwt: &'s [u8], evaluated_at: f64) -> Result<Statement<'s>> {
        if !valid_numeric_date(evaluated_at) {
            return Err(Error::StatementBinding);
        }
        let statement = Statement::parse(jwt, evaluated_at)?;
        if statement.claims.iss.as_ref() != self.authority_id
            || statement.claims.sub.as_ref() != self.authority_id
        {
            return Err(Error::StatementBinding);
        }
        Ok(statement)
    }

    fn current_statement<'s>(
        &self,
        record: &'s FederationRegistryState,
        evaluated_at: f64,
    ) -> Result<Statement<'s>> {
        if record.revision == 0 {
            return Err(Error::NotFound);
        }
        if evaluated_at >= record.configuration_expires_at {
            return Err(Error::Expired);
        }
        let statement =
            self.self_statement(record.entity_configuration_jwt.as_slice(), evaluated_at)?;
        if statement.claims.iat != record.configuration_issued_at
            || statement.claims.exp != record.configuration_expires_at
        {
            return Err(FederationRegistryStoreError::InvalidRecord.into());
        }
        Ok(statement)
    }

    fn previous_statement<'s>(&self, record: &'s FederationRegistryState) -> Result<Statement<'s>> {
        let evaluated_at = f64::midpoint(
            record.configuration_issued_at,
            record.configuration_expires_at,
        );
        self.current_statement(record, evaluated_at)
    }

    fn publication(
        &self,
        state: &FederationRegistryState,
        evaluated_at: f64,
    ) -> Result<PublishedFederationEntityConfiguration> {
        self.current_statement(state, evaluated_at)?;
        let endpoint = configuration_endpoint(self.authority_id)?;
        Ok(PublishedFederationEntityConfiguration::default()
            .with_configuration_endpoint(endpoint.as_str())
            .with_entity_configuration_jwt(state.entity_configuration_jwt.clone())
            .with_expires_at(state.configuration_expires_at)
            .with_registry_revision(state.revision))
    }
}

fn validate_persisted_state(authority_id: &str, record: &FederationRegistryState) -> Result<()> {
    if record.entity_id.as_ref() != authority_id
        || record.revision == 0
        || record.entity_configuration_jwt.is_empty()
        || !valid_numeric_date(record.configuration_issued_at)
        || !valid_numeric_date(record.configuration_expires_at)
        || record.configuration_expires_at <= record.configuration_issued_at
    {
        return Err(FederationRegistryStoreError::InvalidRecord.into());
    }
    enforce_budget(record)
}

fn enforce_budget(record: &FederationRegistryState) -> Result<()> {
    if record
        .active_key_overlap
        .as_option()
        .is_some_and(|overlap| {
            overlap.old_jwks_json.len() > MAX_JSON_BYTES
                || overlap.successor_jwks_json.len() > MAX_JSON_BYTES
        })
        || record.subordinates.len() > MAX_SUBORDINATES
        || record.entity_configuration_jwt.len() > MAX_JSON_BYTES
        || record
            .subordinates
            .iter()
            .try_fold(record.entity_configuration_jwt.len(), |size, child| {
                size.checked_add(child.subordinate_statement_jwt.len())?
                    .checked_add(child.entity_id.len())
            })
            .is_none_or(|total| total > MAX_REGISTRY_BYTES)
    {
        return Err(Error::ResourceLimit);
    }
    Ok(())
}

fn equal_key_sets(left: &FederationSigningJwkSet, right: &FederationSigningJwkSet) -> bool {
    left.keys.len() == right.keys.len() && left.keys.iter().all(|key| right.keys.contains(key))
}

#[cfg(test)]
#[path = "registry/registry_tests.rs"]
mod tests;
