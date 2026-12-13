// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    FederationKeyOverlap, FederationKeyRotationPhase, FederationRegistryState,
    FederationSigningJwkSet, PublishedFederationEntityConfiguration, RotateFederationKeys,
};

use crate::{jwt::encode_bounded_json, validation::MAX_JSON_BYTES};

use super::super::{statement_keys::same_key, validate_trust_chain::parse_anchor_keys};
use super::{equal_key_sets, Error, FederationRegistry, Result, Statement};

impl FederationRegistry<'_> {
    /// Announce a successor proven by both keys, or retire old keys after
    /// every old-key configuration and subordinate statement has expired.
    pub fn rotate_keys(
        &self,
        command: &RotateFederationKeys,
        evaluated_at: f64,
    ) -> Result<PublishedFederationEntityConfiguration> {
        let mut snapshot = self.snapshot(command.expected_revision)?;
        let replacement = self.self_statement(
            command.replacement_configuration_jwt.as_slice(),
            evaluated_at,
        )?;
        if snapshot.revision == 0 {
            return Err(Error::NotFound);
        }
        if replacement.claims.iat <= snapshot.configuration_issued_at {
            return Err(Error::Conflict);
        }
        let overlap = match command.phase.as_known() {
            Some(FederationKeyRotationPhase::Announce) => {
                let active = self.current_statement(&snapshot, evaluated_at)?;
                Some(self.announce(&snapshot, &active, &replacement, command, evaluated_at)?)
            }
            Some(FederationKeyRotationPhase::Retire) => {
                let previous = self.previous_statement(&snapshot)?;
                retire(&snapshot, &previous, &replacement, command, evaluated_at)?;
                None
            }
            _ => return Err(Error::KeyTransition),
        };
        if let Some(overlap) = overlap {
            snapshot = snapshot.with_active_key_overlap(overlap);
        } else {
            snapshot.active_key_overlap.take();
        }
        snapshot.entity_configuration_jwt = command.replacement_configuration_jwt.clone();
        snapshot.configuration_issued_at = replacement.claims.iat;
        snapshot.configuration_expires_at = replacement.claims.exp;
        let committed = self.commit(command.expected_revision, snapshot)?;
        self.publication(&committed, evaluated_at)
    }

    fn announce(
        &self,
        snapshot: &FederationRegistryState,
        active: &Statement<'_>,
        replacement: &Statement<'_>,
        command: &RotateFederationKeys,
        evaluated_at: f64,
    ) -> Result<FederationKeyOverlap> {
        if snapshot.active_key_overlap.is_set() {
            return Err(Error::KeyTransition);
        }
        let witness = command
            .successor_proof_jwt
            .as_ref()
            .ok_or(Error::KeyTransition)?;
        let proof = self.self_statement(witness.as_slice(), evaluated_at)?;
        let old_keys = active.keys()?;
        let combined = replacement.keys()?;
        if replacement.wire.0 != proof.wire.0
            || !old_keys.keys.iter().all(|key| combined.keys.contains(key))
        {
            return Err(Error::KeyTransition);
        }
        let successors = combined
            .keys
            .iter()
            .filter(|candidate| !old_keys.keys.contains(candidate))
            .cloned()
            .collect::<Vec<_>>();
        if successors.len() != 1
            || successors
                .iter()
                .any(|successor| old_keys.keys.iter().any(|old| same_key(successor, old)))
        {
            return Err(Error::KeyTransition);
        }
        let successors = FederationSigningJwkSet::default().with_keys(successors);
        // An old signing key cannot bootstrap itself under a new key ID. The
        // distinct successor separately signs the very same overlap claims.
        replacement.verify(old_keys, Some(combined))?;
        proof.verify(&successors, Some(combined))?;
        let cutoff = snapshot.subordinates.iter().fold(
            active.claims.exp.max(replacement.claims.exp),
            |latest, entry| latest.max(entry.expires_at),
        );
        let mut old_json = encode_bounded_json(old_keys, MAX_JSON_BYTES)?;
        let mut successor_json = encode_bounded_json(&successors, MAX_JSON_BYTES)?;
        Ok(FederationKeyOverlap::default()
            .with_old_jwks_json(core::mem::take(&mut *old_json))
            .with_successor_jwks_json(core::mem::take(&mut *successor_json))
            .with_retire_not_before(cutoff))
    }
}

fn retire(
    snapshot: &FederationRegistryState,
    previous: &Statement<'_>,
    replacement: &Statement<'_>,
    command: &RotateFederationKeys,
    evaluated_at: f64,
) -> Result<()> {
    let overlap = snapshot
        .active_key_overlap
        .as_option()
        .ok_or(Error::KeyTransition)?;
    if command.successor_proof_jwt.is_some()
        || !overlap.retire_not_before.is_finite()
        || evaluated_at < overlap.retire_not_before
    {
        return Err(Error::KeyTransition);
    }
    let old_keys = parse_anchor_keys(overlap.old_jwks_json.as_slice())?;
    let successors = parse_anchor_keys(overlap.successor_jwks_json.as_slice())?;
    // The active overlap may have been refreshed under the successor once
    // both keys were published. Both authorized forms retain the cutoff.
    if previous
        .verify(&successors, Some(previous.keys()?))
        .is_err()
    {
        previous.verify(&old_keys, Some(previous.keys()?))?;
    }
    if !equal_key_sets(replacement.keys()?, &successors) {
        return Err(Error::KeyTransition);
    }
    replacement.verify(&successors, Some(replacement.keys()?))?;
    Ok(())
}
