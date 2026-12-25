// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(
    kani,
    all(
        test,
        any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
    )
))]

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use core::cmp::Reverse;
#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use std::collections::{BinaryHeap, HashMap, HashSet};

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

use crate::SdJwtEnvelopeError;

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use super::{
    collect_disclosure_value_digests, merge_disclosure_digests, resolve_sd_jwt_payload_with,
    AcceptedDisclosures, DisclosureKind, PendingDisclosures, SdJwtProcessingPolicy,
};

#[cfg(kani)]
#[path = "schedule_authenticated_disclosures/order_proof_tests.rs"]
mod order_proof_tests;
#[cfg(kani)]
#[path = "schedule_authenticated_disclosures/proof_tests.rs"]
mod proof_tests;

// Ordering by pass and then by input slot preserves the order in which the
// retry verifier first attempts each reachable disclosure. A FIFO queue
// could surface a different error when independently reachable inputs fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct QueueEntry {
    pass: usize,
    slot: usize,
}

impl QueueEntry {
    fn for_commitment(slot: usize, parent: Option<Self>) -> Result<Self, SdJwtEnvelopeError> {
        let pass = match parent {
            None => 0,
            Some(parent) => parent
                .pass
                .checked_add(usize::from(slot <= parent.slot))
                .ok_or(SdJwtEnvelopeError::UnmatchedDisclosure)?,
        };
        Ok(Self { pass, slot })
    }
}

fn schedule_once(
    matching_slot: Option<usize>,
    parent: Option<QueueEntry>,
    scheduled: &mut [bool],
    enqueue: impl FnOnce(QueueEntry),
) -> Result<(), SdJwtEnvelopeError> {
    let Some(slot) = matching_slot else {
        return Ok(());
    };
    let emitted = scheduled
        .get_mut(slot)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    if !*emitted {
        let entry = QueueEntry::for_commitment(slot, parent)?;
        // Keep the slot marked after popping it. Multiple observations of
        // a commitment cannot enqueue its disclosure again.
        *emitted = true;
        enqueue(entry);
    }
    Ok(())
}

fn visit_ready<Q>(
    ready: &mut Q,
    mut pop: impl FnMut(&mut Q) -> Option<QueueEntry>,
    mut visit: impl FnMut(QueueEntry, &mut Q) -> Result<(), SdJwtEnvelopeError>,
) -> Result<(), SdJwtEnvelopeError> {
    while let Some(entry) = pop(ready) {
        visit(entry, ready)?;
    }
    Ok(())
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
pub(crate) fn resolve_sd_jwt_payload_queued(
    payload: &LegacyJsonValue,
    encoded_disclosures: &[String],
    policy: SdJwtProcessingPolicy,
) -> Result<super::ResolvedSdJwtPayload, SdJwtEnvelopeError> {
    resolve_sd_jwt_payload_with(
        payload,
        encoded_disclosures,
        policy,
        |pending, expected, policy, nodes| {
            accept_queued_disclosures(pending, expected, |disclosure| {
                collect_disclosure_value_digests(disclosure, policy, nodes)
            })
        },
    )
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
fn accept_queued_disclosures(
    mut pending: PendingDisclosures,
    expected: &mut HashSet<super::GuardedDigest>,
    mut collect: impl FnMut(
        &DisclosureKind,
    ) -> Result<HashSet<super::GuardedDigest>, SdJwtEnvelopeError>,
) -> Result<AcceptedDisclosures, SdJwtEnvelopeError> {
    let count = pending.len();
    let mut slot_by_digest = HashMap::with_capacity(count);
    let mut scheduled = Vec::new();
    scheduled
        .try_reserve_exact(count)
        .map_err(|_| SdJwtEnvelopeError::InputTooLarge)?;
    scheduled.resize(count, false);
    let mut queue = BinaryHeap::with_capacity(count);
    for (slot, disclosure) in pending.iter().enumerate() {
        let (digest, _) = disclosure
            .as_ref()
            .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
        slot_by_digest.insert(digest.clone(), slot);
        if expected.contains(digest) {
            schedule_once(Some(slot), None, &mut scheduled, |entry| {
                queue.push(Reverse(entry));
            })?;
        }
    }

    let mut accepted = HashMap::with_capacity(count);
    let mut children = Vec::new();
    visit_ready(
        &mut queue,
        |queue| queue.pop().map(|entry| entry.0),
        |entry, queue| {
            let (digest, disclosure) = pending
                .get_mut(entry.slot)
                .and_then(Option::take)
                .ok_or(SdJwtEnvelopeError::DuplicateDisclosure)?;
            merge_disclosure_digests(collect(&disclosure)?, |child_digest| {
                let matching_slot = slot_by_digest.get(&child_digest).copied();
                if !expected.insert(child_digest) {
                    return false;
                }
                // Digests with no supplied disclosure remain registered for the
                // global uniqueness check, without allocating a queue entry.
                if let Some(slot) = matching_slot {
                    children.push(slot);
                }
                true
            })?;
            for slot in children.drain(..) {
                schedule_once(Some(slot), Some(entry), &mut scheduled, |child| {
                    queue.push(Reverse(child));
                })?;
            }
            if accepted.insert(digest, disclosure).is_some() {
                return Err(SdJwtEnvelopeError::DuplicateDisclosure);
            }
            Ok(())
        },
    )?;

    if accepted.len() == count {
        Ok(accepted)
    } else {
        Err(SdJwtEnvelopeError::UnmatchedDisclosure)
    }
}
