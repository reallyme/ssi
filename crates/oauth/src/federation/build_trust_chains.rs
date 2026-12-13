// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    BuildFederationTrustChains, BuiltFederationTrustChains, FederationDiscoveryClaims,
    FederationTrustChainCandidate,
};
use reallyme_ssi_proto::GuardedBytes;

use crate::{OauthError, OauthResult, Reason};

use super::{decode_entity_statement, validate_entity_identifier};

const MAX_CONFIGURATIONS: usize = 32;
const MAX_SUBORDINATE_STATEMENTS: usize = 64;
const MAX_TRUST_ANCHORS: usize = 16;
const MAX_CHAIN_EDGES: usize = 12;
const MAX_CANDIDATE_CHAINS: usize = 16;
const MAX_GRAPH_BYTES: usize = 1_048_576;
const MAX_SEARCH_STEPS: usize = 2_048;

struct Statement<'a> {
    claims: FederationDiscoveryClaims,
    bytes: &'a GuardedBytes,
}

struct DiscoveryGraph<'graph, 'wire> {
    configurations: BTreeMap<&'graph str, &'graph Statement<'wire>>,
    subordinate_statements: BTreeMap<(&'graph str, &'graph str), &'graph Statement<'wire>>,
    anchors: BTreeSet<&'wire str>,
}

struct Search<'a> {
    subject_statement: &'a GuardedBytes,
    current_entities: BTreeSet<&'a str>,
    current_statements: Vec<&'a GuardedBytes>,
    candidates: Vec<FederationTrustChainCandidate>,
    steps: usize,
}

/// Assemble candidate chains from already collected OpenID Federation statements.
///
/// This corresponds to the assembly step of OpenID Federation §10.1. Each
/// edge needs a matching authority hint and subordinate statement. A cycle
/// does not disqualify independent paths. Each returned token remains subject
/// to the separate signature, constraint, and metadata validation steps.
pub fn build_trust_chains(
    request: &BuildFederationTrustChains,
) -> OauthResult<BuiltFederationTrustChains> {
    check_request_budget(request)?;
    let subject: &str = request.subject_entity_id.as_ref();
    validate_entity_identifier(subject)?;

    let configurations = request
        .entity_configurations
        .iter()
        .map(|token| parse_statement(token, true))
        .collect::<OauthResult<Vec<_>>>()?;
    let subordinate_statements = request
        .subordinate_statements
        .iter()
        .map(|token| parse_statement(token, false))
        .collect::<OauthResult<Vec<_>>>()?;
    let graph = DiscoveryGraph::new(&configurations, &subordinate_statements, request)?;

    let leaf = graph.configurations.get(subject).ok_or_else(invalid)?;
    let mut search = Search {
        subject_statement: leaf.bytes,
        current_entities: BTreeSet::from([subject]),
        current_statements: Vec::new(),
        candidates: Vec::new(),
        steps: 0,
    };
    search.walk(&graph, leaf)?;
    Ok(BuiltFederationTrustChains::default().with_candidates(search.candidates))
}

impl<'graph, 'wire> DiscoveryGraph<'graph, 'wire> {
    fn new(
        configurations: &'graph [Statement<'wire>],
        subordinates: &'graph [Statement<'wire>],
        request: &'wire BuildFederationTrustChains,
    ) -> OauthResult<Self> {
        let mut graph = Self {
            configurations: BTreeMap::new(),
            subordinate_statements: BTreeMap::new(),
            anchors: BTreeSet::new(),
        };
        for statement in configurations {
            if graph
                .configurations
                .insert(statement.claims.sub.as_ref(), statement)
                .is_some()
            {
                return Err(invalid());
            }
        }
        for statement in subordinates {
            let edge = (statement.claims.sub.as_ref(), statement.claims.iss.as_ref());
            if graph
                .subordinate_statements
                .insert(edge, statement)
                .is_some()
            {
                return Err(invalid());
            }
        }
        for anchor in &request.trust_anchor_entity_ids {
            let anchor: &str = anchor.as_ref();
            validate_entity_identifier(anchor)?;
            if !graph.anchors.insert(anchor) {
                return Err(invalid());
            }
        }
        Ok(graph)
    }
}

impl<'a> Search<'a> {
    fn walk(
        &mut self,
        graph: &DiscoveryGraph<'a, 'a>,
        configuration: &'a Statement<'a>,
    ) -> OauthResult<()> {
        let subject: &str = configuration.claims.sub.as_ref();
        if graph.anchors.contains(subject) {
            self.record_candidate(configuration)?;
        }

        let mut superiors = BTreeSet::new();
        superiors.extend(
            configuration
                .claims
                .authority_hints
                .iter()
                .map(AsRef::<str>::as_ref),
        );
        for superior in superiors {
            self.steps = self.steps.checked_add(1).ok_or_else(too_large)?;
            if self.steps > MAX_SEARCH_STEPS {
                return Err(too_large());
            }
            if self.current_entities.contains(superior) {
                continue;
            }
            let (Some(edge), Some(configuration)) = (
                graph.subordinate_statements.get(&(subject, superior)),
                graph.configurations.get(superior),
            ) else {
                continue;
            };
            if self.current_statements.len() == MAX_CHAIN_EDGES {
                return Err(too_large());
            }

            self.current_entities.insert(superior);
            self.current_statements.push(edge.bytes);
            self.walk(graph, configuration)?;
            self.current_statements.pop();
            self.current_entities.remove(superior);
        }
        Ok(())
    }

    fn record_candidate(&mut self, anchor: &Statement<'_>) -> OauthResult<()> {
        if self.candidates.len() == MAX_CANDIDATE_CHAINS {
            return Err(too_large());
        }
        let mut statements = vec![self.subject_statement.clone()];
        statements.extend(self.current_statements.iter().map(|&bytes| bytes.clone()));
        if !self.current_statements.is_empty() {
            statements.push(anchor.bytes.clone());
        }
        self.candidates.push(
            FederationTrustChainCandidate::default()
                .with_trust_anchor_entity_id(anchor.claims.sub.clone())
                .with_statements(statements),
        );
        Ok(())
    }
}

fn parse_statement(bytes: &GuardedBytes, configuration: bool) -> OauthResult<Statement<'_>> {
    let claims: FederationDiscoveryClaims = decode_entity_statement(bytes.as_slice())?;
    validate_entity_identifier(claims.iss.as_ref())?;
    validate_entity_identifier(claims.sub.as_ref())?;
    if configuration != (claims.iss.as_ref() == claims.sub.as_ref())
        || (!configuration && !claims.authority_hints.is_empty())
    {
        return Err(invalid());
    }
    if claims.authority_hints.len() > MAX_CONFIGURATIONS {
        return Err(too_large());
    }
    let mut hints = BTreeSet::new();
    for hint in &claims.authority_hints {
        let hint: &str = hint.as_ref();
        validate_entity_identifier(hint)?;
        if !hints.insert(hint) {
            return Err(invalid());
        }
    }
    Ok(Statement { claims, bytes })
}

fn check_request_budget(request: &BuildFederationTrustChains) -> OauthResult<()> {
    if request.entity_configurations.len() > MAX_CONFIGURATIONS
        || request.subordinate_statements.len() > MAX_SUBORDINATE_STATEMENTS
        || request.trust_anchor_entity_ids.len() > MAX_TRUST_ANCHORS
    {
        return Err(too_large());
    }
    if request.trust_anchor_entity_ids.is_empty() {
        return Err(invalid());
    }

    let bytes = request
        .entity_configurations
        .iter()
        .chain(request.subordinate_statements.iter());
    let size = bytes
        .map(|value| value.len())
        .chain(
            request
                .trust_anchor_entity_ids
                .iter()
                .map(|anchor| anchor.as_ref().len()),
        )
        .try_fold(0usize, |size, length| size.checked_add(length))
        .ok_or_else(too_large)?;
    if size > MAX_GRAPH_BYTES {
        return Err(too_large());
    }
    Ok(())
}

fn invalid() -> OauthError {
    OauthError::new(Reason::InvalidMetadata)
}

fn too_large() -> OauthError {
    OauthError::new(Reason::MetadataResponseTooLarge)
}

#[cfg(test)]
#[path = "build_trust_chains_tests.rs"]
mod tests;
