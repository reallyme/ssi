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
#![allow(clippy::expect_used)]

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use core::cell::Cell;
#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use core::cmp::Reverse;
#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use std::collections::{BTreeMap, BinaryHeap};

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

use super::IetfSdJwtVcError;
#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
use super::{process_sd_jwt_disclosures_with, DisclosureAcceptance, ProcessedSdJwt};

#[cfg(kani)]
#[path = "digest_queue_order_proof_tests.rs"]
mod order_proof_tests;

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HeapOperations {
    pub(crate) pushes: usize,
    pub(crate) pops: usize,
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
pub(crate) fn process_with_counted_retries(
    payload: &LegacyJsonValue,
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

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
pub(crate) fn process_with_digest_queue(
    payload: &LegacyJsonValue,
    disclosures: &[String],
    operations: &mut HeapOperations,
) -> Result<ProcessedSdJwt, IetfSdJwtVcError> {
    process_sd_jwt_disclosures_with(payload, disclosures, |index, acceptance| {
        accept_with_digest_queue(index, acceptance, |event| operations.record(event))
    })
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
pub(crate) fn process_with_uninstrumented_queue(
    payload: &LegacyJsonValue,
    disclosures: &[String],
) -> Result<ProcessedSdJwt, IetfSdJwtVcError> {
    process_sd_jwt_disclosures_with(payload, disclosures, |index, acceptance| {
        accept_with_digest_queue(index, acceptance, |_| {})
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReadyDisclosure {
    pass: usize,
    rank: usize,
}

impl ReadyDisclosure {
    fn for_commitment(rank: usize, parent: Option<Self>) -> Result<Self, IetfSdJwtVcError> {
        let pass = match parent {
            None => 0,
            Some(parent) => parent
                .pass
                .checked_add(usize::from(rank <= parent.rank))
                .ok_or(IetfSdJwtVcError::DisclosureDigestMismatch)?,
        };
        Ok(Self { pass, rank })
    }
}

fn visit_ready<Q>(
    ready: &mut Q,
    mut pop: impl FnMut(&mut Q) -> Option<ReadyDisclosure>,
    mut visit: impl FnMut(ReadyDisclosure, &mut Q) -> Result<(), IetfSdJwtVcError>,
) -> Result<(), IetfSdJwtVcError> {
    while let Some(entry) = pop(ready) {
        visit(entry, ready)?;
    }
    Ok(())
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
enum HeapEvent {
    Push,
    Pop,
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
impl HeapOperations {
    fn record(&mut self, event: HeapEvent) {
        let count = match event {
            HeapEvent::Push => &mut self.pushes,
            HeapEvent::Pop => &mut self.pops,
        };
        *count = count.checked_add(1).expect("heap operation count");
    }
}

#[cfg(all(
    test,
    any(feature = "native", all(target_arch = "wasm32", feature = "wasm"))
))]
fn accept_with_digest_queue(
    index: &BTreeMap<String, usize>,
    acceptance: &mut DisclosureAcceptance<'_>,
    mut observe: impl FnMut(HeapEvent),
) -> Result<(), IetfSdJwtVcError> {
    // BTreeMap iteration gives each supplied digest the same rank it has
    // in a retry pass. Keep the original index for returning input order.
    let ordered: Vec<_> = index.iter().collect();
    let mut pending = BTreeMap::new();
    let mut ready = BinaryHeap::with_capacity(ordered.len());
    for (rank, (digest, _)) in ordered.iter().copied().enumerate() {
        if acceptance.expected.contains(digest) {
            ready.push(Reverse(ReadyDisclosure::for_commitment(rank, None)?));
            observe(HeapEvent::Push);
        } else {
            pending.insert(digest.as_str(), rank);
        }
    }

    let mut children = Vec::new();
    visit_ready(
        &mut ready,
        |ready| ready.pop().map(|entry| entry.0),
        |parent, ready| {
            observe(HeapEvent::Pop);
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
                let (digest, _) = ordered
                    .get(rank)
                    .ok_or(IetfSdJwtVcError::InvalidDisclosure)?;
                if pending.remove(digest.as_str()).is_none() {
                    return Err(IetfSdJwtVcError::InvalidDisclosure);
                }
                ready.push(Reverse(ReadyDisclosure::for_commitment(
                    rank,
                    Some(parent),
                )?));
                observe(HeapEvent::Push);
            }
            Ok(())
        },
    )?;

    if pending.is_empty() {
        Ok(())
    } else {
        Err(IetfSdJwtVcError::DisclosureDigestMismatch)
    }
}
