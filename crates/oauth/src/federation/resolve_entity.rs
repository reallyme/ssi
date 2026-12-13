// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    FederationSigningJwkSet, FederationTrustChainCandidate, FetchFederationEntityConfiguration,
    FetchFederationSubordinateStatement, ResolveFederationEntity, ResolvedFederationEntity,
    ValidateFederationTrustChain,
};
use reallyme_ssi_proto::{GuardedBytes, GuardedJsonString};

use crate::{MetadataFetcher, OauthError, OauthResult, Reason};
use thiserror::Error;

use super::validate_trust_chain::{
    invalid, parse_anchor_keys, valid_numeric_date, verification_failed, Statement,
};
use super::{
    fetch_entity_configuration, fetch_subordinate_statement, validate_entity_identifier,
    validate_trust_chain,
};

const MAX_CONFIGURATIONS: usize = 32;
const MAX_EDGES: usize = 64;
const MAX_SEARCH_STEPS: usize = 128;
const MAX_CHAIN_ENTITIES: usize = 13;
const MAX_DISCOVERY_BYTES: usize = 1024 * 1024;
const FEDERATION_ENTITY: &str = "federation_entity";
const FETCH_ENDPOINT: &str = "federation_fetch_endpoint";

struct Configuration {
    jwt: GuardedBytes,
    hints: Vec<GuardedJsonString>,
    fetch_endpoint: Option<GuardedJsonString>,
}

type EntityId = GuardedJsonString;
type DiscoveredEdge = (EntityId, EntityId);

struct Discovery<'a> {
    fetcher: &'a dyn MetadataFetcher,
    request: &'a ResolveFederationEntity,
    configurations: BTreeMap<EntityId, Option<Configuration>>,
    statements: BTreeMap<DiscoveredEdge, Option<GuardedBytes>>,
    pinned: FederationSigningJwkSet,
    steps: usize,
    received_bytes: usize,
}

#[derive(Debug, Error)]
enum DiscoveryError {
    #[error(transparent)]
    Rejected(#[from] OauthError),
    #[error("Federation discovery work limit exceeded")]
    Budget,
}

type DiscoveryResult<T> = Result<T, DiscoveryError>;

impl From<DiscoveryError> for OauthError {
    fn from(error: DiscoveryError) -> Self {
        match error {
            DiscoveryError::Rejected(error) => error,
            DiscoveryError::Budget => Self::new(Reason::MetadataResponseTooLarge),
        }
    }
}

/// Resolve an entity from its HTTPS configuration to one configured trust anchor.
///
/// Each discovered configuration and subordinate statement is checked before
/// its graph edges can be followed. The selected path must also pass complete
/// signature, constraint, and metadata-policy validation under the anchor pin.
pub fn resolve_entity(
    fetcher: &dyn MetadataFetcher,
    request: &ResolveFederationEntity,
) -> OauthResult<ResolvedFederationEntity> {
    validate_entity_identifier(request.entity_id.as_ref())?;
    validate_entity_identifier(request.trust_anchor_entity_id.as_ref())?;
    if !valid_numeric_date(request.evaluated_at) {
        return Err(invalid());
    }

    let mut discovery = Discovery {
        fetcher,
        request,
        configurations: BTreeMap::new(),
        statements: BTreeMap::new(),
        pinned: parse_anchor_keys(&request.trust_anchor_jwks_json)?,
        received_bytes: 0,
        steps: 0,
    };
    let entity_id = &request.entity_id;
    discovery.fetch_configuration(entity_id)?;
    let mut path = vec![entity_id.clone()];
    discovery.search(&mut path)?.ok_or_else(verification_failed)
}

impl Discovery<'_> {
    fn fetch_configuration(&mut self, id: &EntityId) -> DiscoveryResult<()> {
        if let Some(previous) = self.configurations.get(id) {
            return previous
                .as_ref()
                .map(|_| ())
                .ok_or_else(|| verification_failed().into());
        }
        if self.configurations.len() == MAX_CONFIGURATIONS {
            return Err(DiscoveryError::Budget);
        }
        let request = FetchFederationEntityConfiguration::default().with_entity_id(id.clone());
        let result = (|| {
            let mut received = fetch_entity_configuration(self.fetcher, &request)?;
            self.count_bytes(received.configuration_jwt.len())?;
            self.validate_configuration(id, core::mem::take(&mut received.configuration_jwt))
                .map_err(Into::into)
        })();
        match result {
            Ok(configuration) => {
                self.configurations.insert(id.clone(), Some(configuration));
                Ok(())
            }
            Err(error) => {
                self.configurations.insert(id.clone(), None);
                Err(error)
            }
        }
    }

    fn validate_configuration(
        &self,
        entity: &EntityId,
        jwt: GuardedBytes,
    ) -> OauthResult<Configuration> {
        let statement = Statement::parse(&jwt, self.request.evaluated_at)?;
        let anchors = (entity == &self.request.trust_anchor_entity_id).then_some(&self.pinned);
        statement.verify(statement.keys()?, anchors)?;
        let hints = statement.claims.authority_hints.iter().cloned().collect();
        let endpoint = statement
            .wire
            .0
            .get("metadata")
            .and_then(|metadata| metadata.get(FEDERATION_ENTITY))
            .and_then(|federation| federation.get(FETCH_ENDPOINT))
            .map(|endpoint| endpoint.as_str().ok_or_else(invalid))
            .transpose()?;
        if let Some(endpoint) = endpoint {
            crate::validation::validate_public_https_url(endpoint)?;
        }
        let fetch_endpoint = endpoint.map(|endpoint| endpoint.to_owned().into());
        Ok(Configuration {
            jwt,
            hints,
            fetch_endpoint,
        })
    }

    fn search(
        &mut self,
        path: &mut Vec<EntityId>,
    ) -> DiscoveryResult<Option<ResolvedFederationEntity>> {
        self.steps = self.steps.checked_add(1).ok_or(DiscoveryError::Budget)?;
        if self.steps > MAX_SEARCH_STEPS {
            return Err(DiscoveryError::Budget);
        }
        let current = path.last().ok_or_else(invalid)?.clone();
        if current == self.request.trust_anchor_entity_id {
            return Ok(self.validate_candidate(path).ok());
        }
        if path.len() == MAX_CHAIN_ENTITIES {
            return Ok(None);
        }

        let hints = self.configuration(&current)?.hints.clone();
        for superior in hints {
            if path.contains(&superior) {
                continue;
            }
            if self.try_discover_edge(&current, &superior)?.is_none() {
                continue;
            }
            path.push(superior);
            let found = self.search(path)?;
            path.pop();
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    fn try_discover_edge(
        &mut self,
        subject: &EntityId,
        superior: &EntityId,
    ) -> DiscoveryResult<Option<()>> {
        // An unavailable or invalid branch must not reject an independent
        // path to the same anchor. Budget exhaustion ends the entire search.
        self.fetch_configuration(superior)
            .and_then(|_| self.fetch_edge(subject, superior))
            .map(Some)
            .or_else(skip_rejected)
    }

    fn fetch_edge(&mut self, subject: &EntityId, superior: &EntityId) -> DiscoveryResult<()> {
        let edge = (subject.clone(), superior.clone());
        if let Some(previous) = self.statements.get(&edge) {
            return previous
                .as_ref()
                .map(|_| ())
                .ok_or_else(|| verification_failed().into());
        }
        if self.statements.len() == MAX_EDGES {
            return Err(DiscoveryError::Budget);
        }

        let endpoint = self
            .configuration(superior)?
            .fetch_endpoint
            .clone()
            .ok_or_else(invalid)?;
        let request = FetchFederationSubordinateStatement::default()
            .with_issuer_entity_id(superior.clone())
            .with_subordinate_entity_id(subject.clone())
            .with_fetch_endpoint(endpoint);
        let result = (|| {
            let mut response = fetch_subordinate_statement(self.fetcher, &request)?;
            self.count_bytes(response.subordinate_statement_jwt.len())?;
            self.validate_edge(subject, superior, &response.subordinate_statement_jwt)?;
            Ok(core::mem::take(&mut response.subordinate_statement_jwt))
        })();
        match result {
            Ok(jwt) => {
                self.statements.insert(edge, Some(jwt));
                Ok(())
            }
            Err(error) => {
                self.statements.insert(edge, None);
                Err(error)
            }
        }
    }

    fn validate_edge(
        &self,
        subject: &EntityId,
        superior: &EntityId,
        jwt: &GuardedBytes,
    ) -> OauthResult<()> {
        let issuer = self.configuration(superior)?;
        let subject = self.configuration(subject)?;
        let at = self.request.evaluated_at;
        let authority = Statement::parse(&issuer.jwt, at)?;
        let subordinate_statement = Statement::parse(jwt, at)?;
        subordinate_statement.verify(authority.keys()?, None)?;
        let child = Statement::parse(&subject.jwt, at)?;
        // Anchor-to-leaf validation still determines trust. This check binds
        // each configuration used for discovery to its received endorsement.
        child.verify(child.keys()?, Some(subordinate_statement.keys()?))
    }

    fn validate_candidate(&self, path: &[EntityId]) -> OauthResult<ResolvedFederationEntity> {
        let initial = path.first().ok_or_else(invalid)?;
        let anchor = path.last().ok_or_else(invalid)?;
        let mut statements = vec![self.configuration(initial)?.jwt.clone()];
        for edge in path.windows(2) {
            let [subject, issuer] = edge else {
                return Err(invalid());
            };
            let jwt = self
                .statements
                .get(&(subject.clone(), issuer.clone()))
                .and_then(Option::as_ref)
                .ok_or_else(invalid)?;
            statements.push(jwt.clone());
        }
        if initial != anchor {
            statements.push(self.configuration(anchor)?.jwt.clone());
        }
        let candidate = FederationTrustChainCandidate::default()
            .with_trust_anchor_entity_id(anchor.clone())
            .with_statements(statements);
        let validation = ValidateFederationTrustChain::default()
            .with_subject_entity_id(initial.clone())
            .with_trust_anchor_entity_id(anchor.clone())
            .with_evaluated_at(self.request.evaluated_at)
            .with_trust_anchor_jwks_json(self.request.trust_anchor_jwks_json.clone())
            .with_candidate(candidate.clone());
        let chain = validate_trust_chain(&validation)?;
        Ok(ResolvedFederationEntity::default()
            .with_chain(chain)
            .with_accepted_statements(candidate))
    }

    fn configuration(&self, id: &EntityId) -> OauthResult<&Configuration> {
        self.configurations
            .get(id)
            .and_then(Option::as_ref)
            .ok_or_else(invalid)
    }

    fn count_bytes(&mut self, accepted_bytes: usize) -> DiscoveryResult<()> {
        self.received_bytes = self
            .received_bytes
            .checked_add(accepted_bytes)
            .ok_or(DiscoveryError::Budget)?;
        if self.received_bytes > MAX_DISCOVERY_BYTES {
            return Err(DiscoveryError::Budget);
        }
        Ok(())
    }
}

fn skip_rejected<T>(error: DiscoveryError) -> DiscoveryResult<Option<T>> {
    match error {
        DiscoveryError::Rejected(_) => Ok(None),
        DiscoveryError::Budget => Err(error),
    }
}

#[cfg(test)]
#[path = "resolve_entity_tests.rs"]
mod tests;
