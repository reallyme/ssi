// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]
#![allow(clippy::expect_used)]

use core::cell::Cell;
use core::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use serde_json::Value;

use super::{
    process_sd_jwt_disclosures_with, DisclosureAcceptance, IetfSdJwtVcError, ProcessedSdJwt,
};

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HeapOperations {
    pub(crate) pushes: usize,
    pub(crate) pops: usize,
}

pub(crate) fn process_with_counted_retries(
    payload: &Value,
    disclosures: &[String],
    visits: &Cell<usize>,
) -> Result<ProcessedSdJwt, IetfSdJwtVcError> {
    process_sd_jwt_disclosures_with(payload, disclosures, |index, acceptance| {
        // Counting at iteration measures scans of accepted slots too. The
        // apply callback runs only for entries that are still pending.
        acceptance.resolve_with_retries(index.iter().inspect(|_| {
            visits.set(visits.get().checked_add(1).expect("retry visit count"));
        }))
    })
}

pub(crate) fn process_with_digest_queue(
    payload: &Value,
    disclosures: &[String],
    operations: &mut HeapOperations,
) -> Result<ProcessedSdJwt, IetfSdJwtVcError> {
    process_sd_jwt_disclosures_with(payload, disclosures, |index, acceptance| {
        accept_with_digest_queue(index, acceptance, operations)
    })
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ReadyDisclosure {
    pass: usize,
    rank: usize,
}

fn accept_with_digest_queue(
    index: &BTreeMap<String, usize>,
    acceptance: &mut DisclosureAcceptance<'_>,
    operations: &mut HeapOperations,
) -> Result<(), IetfSdJwtVcError> {
    // BTreeMap iteration gives each supplied digest the same rank it has
    // in a retry pass. Keep the original index for returning input order.
    let ordered: Vec<_> = index.iter().collect();
    let mut pending = BTreeMap::new();
    let mut ready = BinaryHeap::with_capacity(ordered.len());
    for (rank, (digest, _)) in ordered.iter().copied().enumerate() {
        if acceptance.expected.contains(digest) {
            push(&mut ready, ReadyDisclosure { pass: 0, rank }, operations);
        } else {
            pending.insert(digest.as_str(), rank);
        }
    }

    let mut children = Vec::new();
    while let Some(Reverse(parent)) = ready.pop() {
        operations.pops = operations.pops.checked_add(1).expect("heap pop count");
        let (_, &index) = ordered
            .get(parent.rank)
            .ok_or(IetfSdJwtVcError::InvalidDisclosure)?;
        acceptance.register(index, |commitments| {
            for digest in commitments {
                if let Some(rank) = pending.get(digest.as_str()) {
                    children.push(*rank);
                }
            }
        })?;
        for rank in children.drain(..) {
            // Compute the first retry pass that can observe this child.
            // A digest earlier in the sorted index waits for the next pass.
            let pass = parent
                .pass
                .checked_add(usize::from(rank <= parent.rank))
                .ok_or(IetfSdJwtVcError::DisclosureDigestMismatch)?;
            let (digest, _) = ordered
                .get(rank)
                .ok_or(IetfSdJwtVcError::InvalidDisclosure)?;
            if pending.remove(digest.as_str()).is_none() {
                return Err(IetfSdJwtVcError::InvalidDisclosure);
            }
            push(&mut ready, ReadyDisclosure { pass, rank }, operations);
        }
    }

    if pending.is_empty() {
        Ok(())
    } else {
        Err(IetfSdJwtVcError::DisclosureDigestMismatch)
    }
}

fn push(
    ready: &mut BinaryHeap<Reverse<ReadyDisclosure>>,
    entry: ReadyDisclosure,
    operations: &mut HeapOperations,
) {
    ready.push(Reverse(entry));
    operations.pushes = operations.pushes.checked_add(1).expect("heap push count");
}
