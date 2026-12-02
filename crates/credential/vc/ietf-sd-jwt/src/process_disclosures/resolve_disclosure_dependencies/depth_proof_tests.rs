// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

use super::{disclosure_pass_schedule, resolve_scheduled_disclosure_passes, IetfSdJwtVcError};

const SLOTS: usize = 4;

#[derive(Clone, Copy, kani::Arbitrary)]
enum CommitmentSource {
    Issuer,
    Disclosure(u8),
    Unrooted,
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn retry_scans_are_bounded_by_authenticated_dependency_depth() {
    let sources: [CommitmentSource; SLOTS] = kani::any();
    let order: [u8; SLOTS] = kani::any();
    let mut represented = [false; SLOTS];
    for node in order {
        let node = usize::from(node);
        kani::assume(node < SLOTS);
        kani::assume(!represented[node]);
        represented[node] = true;
    }

    // A successfully registered digest has one source because duplicate
    // registrations abort. Topological numbering permits arbitrary branching.
    // An unavailable source also represents a node outside the rooted graph.
    let mut depths = [0u8; SLOTS];
    for (node, source) in sources.into_iter().enumerate() {
        depths[node] = match source {
            CommitmentSource::Issuer => 1,
            CommitmentSource::Unrooted => 0,
            CommitmentSource::Disclosure(parent) => {
                let parent = usize::from(parent);
                kani::assume(parent < node);
                let parent_depth = depths[parent];
                if parent_depth == 0 {
                    0
                } else {
                    parent_depth.checked_add(1).expect("dependency depth")
                }
            }
        };
    }

    let height = depths.into_iter().max().expect("nonempty graph");
    let has_unrooted = depths.contains(&0);
    let pass_bound = height
        .checked_add(u8::from(has_unrooted))
        .expect("one terminal pass")
        .max(1);
    let passes = Cell::new(0u8);
    let seen = Cell::new([false; SLOTS]);
    let schedule = disclosure_pass_schedule(SLOTS)
        .expect("supported graph width")
        .inspect(|_| {
            let completed = passes.get();
            assert!(completed < pass_bound);
            let accepted = seen.get();
            for (depth, was_accepted) in depths.into_iter().zip(accepted) {
                // After k complete scans, all rooted nodes at depth <= k
                // have been accepted, independent of the scan permutation.
                assert!(depth == 0 || depth > completed || was_accepted);
                assert!(depth != 0 || !was_accepted);
            }
            passes.set(completed.checked_add(1).expect("next pass"));
        });

    let accept = |node: usize| {
        let mut accepted = seen.get();
        assert!(!accepted[node]);
        let ready = match sources[node] {
            CommitmentSource::Issuer => true,
            CommitmentSource::Disclosure(parent) => accepted[usize::from(parent)],
            CommitmentSource::Unrooted => false,
        };
        if ready {
            accepted[node] = true;
            seen.set(accepted);
        }
        ready
    };

    // Indices retain their original identities while the iterator uses
    // digest order, modeled by the symbolic scan permutation.
    let ordered = order.map(usize::from);
    let mut bitmap = [false; SLOTS];
    let result = resolve_scheduled_disclosure_passes(
        schedule,
        ordered.iter().zip(&ordered),
        &mut bitmap,
        |_, node| Ok(accept(node)),
    );
    assert_eq!(bitmap, seen.get());

    let accepted = seen.get();
    assert_eq!(accepted, depths.map(|depth| depth != 0));
    if has_unrooted {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(
                    IetfSdJwtVcError::DisclosureDigestMismatch
                )))
        );
    } else {
        assert!(result.is_ok());
    }
    assert!((1..=pass_bound).contains(&passes.get()));
    kani::cover!(height == 0 && passes.get() == 1 && result.is_err());
    kani::cover!(height == 3 && has_unrooted && passes.get() == 4 && result.is_err());
    kani::cover!(height == 4 && passes.get() == 4 && result.is_ok());
    kani::cover!(
        matches!(sources[2], CommitmentSource::Disclosure(0))
            && matches!(sources[3], CommitmentSource::Disclosure(0))
            && height == 2
            && passes.get() == 2
            && result.is_ok()
    );
}
