// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::resolve_disclosure_dependencies;
use super::{visit_ready, IetfSdJwtVcError, ReadyDisclosure};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

const NODES: usize = 4;
const ALL: u8 = 0b1111;

#[derive(Clone, Copy)]
struct Graph {
    children: [u8; NODES],
    malformed: Option<u8>,
    expected: u8,
    validated: u8,
    trace: u16,
}

impl Graph {
    fn is_expected(&self, node: u8) -> bool {
        self.expected & (1 << node) != 0
    }

    fn validate(&mut self, node: u8) -> Result<u8, IetfSdJwtVcError> {
        let bit = 1 << node;
        assert!(self.is_expected(node) && self.validated & bit == 0);
        // Include a failing validation in the trace. A matcher that chooses
        // a different failing node cannot hide behind the same error class.
        self.trace = (self.trace << 3) | u16::from(node + 1);
        if self.malformed == Some(node) {
            return Err(IetfSdJwtVcError::ReservedClaimKey);
        }
        let new = *self.children.get(usize::from(node)).expect("graph node");
        if self.expected & new != 0 {
            return Err(IetfSdJwtVcError::InvalidSdClaim);
        }
        self.expected |= new;
        self.validated |= bit;
        Ok(new)
    }
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn authenticated_queue_preserves_validation_order_on_branching_dags() {
    // Edges go from lower to higher topological ID. The scan ranks are a
    // symbolic permutation, independent of those IDs and the issuer roots.
    let order: [u8; NODES] = kani::any();
    let mut order_mask = 0;
    for node in order {
        kani::assume(node < 4 && order_mask & (1 << node) == 0);
        order_mask |= 1 << node;
    }
    let roots = kani::any::<u8>() & ALL;
    let children = [
        kani::any::<u8>() & 0b1110,
        kani::any::<u8>() & 0b1100,
        kani::any::<u8>() & 0b1000,
        0,
    ];
    let malformed: Option<u8> = kani::any();
    let mut retries = Graph {
        children,
        malformed,
        expected: roots,
        validated: 0,
        trace: 0,
    };
    let mut queue_graph = retries;

    let slots = [0, 1, 2, 3];
    let mut accepted = [false; NODES];
    let retry_result = resolve_disclosure_dependencies(
        order.iter().zip(slots.iter()),
        &mut accepted,
        |&node, _| {
            if !retries.is_expected(node) {
                return Ok(false);
            }
            retries.validate(node)?;
            Ok(true)
        },
    );

    let queue_result = run_queue(order, roots, &mut queue_graph);
    assert_eq!(queue_graph.trace, retries.trace);
    assert_eq!(queue_graph.validated, retries.validated);
    assert_eq!(
        queue_result.as_ref().map_err(core::mem::discriminant),
        retry_result.as_ref().map_err(core::mem::discriminant),
    );

    let fork = children
        .first()
        .is_some_and(|edges| edges.count_ones() >= 2);
    kani::cover!(fork && roots == 1 && queue_result.is_ok());
    kani::cover!(fork && roots == 1 && order.first() == Some(&1) && queue_result.is_ok());
    kani::cover!(
        ((queue_result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(IetfSdJwtVcError::InvalidSdClaim)))
    );
    kani::cover!(
        ((queue_result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(IetfSdJwtVcError::ReservedClaimKey)))
    );
    kani::cover!(
        queue_graph.validated != 0
            && ((queue_result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(
                    IetfSdJwtVcError::DisclosureDigestMismatch
                )))
    );
}

type Ready = [Option<ReadyDisclosure>; NODES];

fn run_queue(order: [u8; NODES], roots: u8, graph: &mut Graph) -> Result<(), IetfSdJwtVcError> {
    let mut ready = [None; NODES];
    let mut scheduled = [false; NODES];
    enqueue(&mut ready, &mut scheduled, &order, roots, None)?;
    // The finite model uses the same minimum priority as the native heap.
    visit_ready(&mut ready, pop_minimum, |entry, ready| {
        let node = *order.get(entry.rank).expect("scheduled rank");
        let children = graph.validate(node)?;
        enqueue(ready, &mut scheduled, &order, children, Some(entry))
    })?;
    if graph.validated == ALL {
        Ok(())
    } else {
        Err(IetfSdJwtVcError::DisclosureDigestMismatch)
    }
}

fn enqueue(
    ready: &mut Ready,
    scheduled: &mut [bool; NODES],
    order: &[u8; NODES],
    commitments: u8,
    parent: Option<ReadyDisclosure>,
) -> Result<(), IetfSdJwtVcError> {
    for (rank, &node) in order.iter().enumerate() {
        if commitments & (1 << node) != 0 {
            let scheduled = scheduled.get_mut(rank).expect("valid rank");
            assert!(!*scheduled);
            *scheduled = true;
            *ready.get_mut(rank).expect("valid rank") =
                Some(ReadyDisclosure::for_commitment(rank, parent)?);
        }
    }
    Ok(())
}

fn pop_minimum(ready: &mut Ready) -> Option<ReadyDisclosure> {
    let minimum = ready.iter().flatten().copied().min()?;
    ready.get_mut(minimum.rank).and_then(Option::take)
}
