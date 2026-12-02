// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    count_node, merge_disclosure_digests, resolve_disclosed_child, validate_disclosed_subtree,
    visit_validation_node, SdJwtEnvelopeError, SdJwtProcessingPolicy,
};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(4)]
fn validation_charges_siblings_and_revealed_subtrees_to_one_budget() {
    let initial: usize = kani::any();
    let max_nodes: usize = kani::any();
    let first_present: bool = kani::any();
    let second_present: bool = kani::any();
    let reverse: bool = kani::any();
    let policy = SdJwtProcessingPolicy {
        max_depth: 2,
        max_nodes,
    };
    let mut nodes = initial;
    let result = visit_validation_node(0, policy, &mut nodes, |nodes| {
        visit_validation_node(1, policy, nodes, |_| Ok(()))?;
        visit_validation_node(1, policy, nodes, |_| Ok(()))
    })
    .and_then(|()| {
        let disclosures = if reverse {
            [second_present, first_present]
        } else {
            [first_present, second_present]
        };
        for present in disclosures {
            if present {
                validate_disclosed_subtree(&mut nodes, |depth, nodes| {
                    assert_eq!(depth, 0);
                    visit_validation_node(depth, policy, nodes, |_| Ok(()))
                })?;
            }
        }
        Ok(())
    });

    // Use a wider sum to distinguish a legitimate maximum from overflow.
    let issuer_nodes = initial as u128 + 3;
    let total = issuer_nodes + u128::from(first_present) + u128::from(second_present);
    let limit = max_nodes as u128;
    assert_eq!(result.is_ok(), total <= limit);
    assert!(matches!(
        result,
        Ok(()) | Err(SdJwtEnvelopeError::ProcessingNodeLimitExceeded)
    ));
    if result.is_ok() {
        assert_eq!(nodes as u128, total);
    }
    kani::cover!(issuer_nodes > limit && initial as u128 + 2 == limit && result.is_err());
    kani::cover!(issuer_nodes + 1 == limit && first_present && second_present && result.is_err());
    kani::cover!(reverse && first_present && second_present && total == limit && result.is_ok());
    kani::cover!(initial == usize::MAX && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn reconstructed_depth_includes_the_path_from_the_issuer_root() {
    let parent_depth: usize = kani::any();
    let max_depth: usize = kani::any();
    let policy = SdJwtProcessingPolicy {
        max_depth,
        max_nodes: 1,
    };
    let mut nodes = 0;
    let mut entered = false;
    let result = resolve_disclosed_child(parent_depth, |child_depth| {
        entered = true;
        assert_eq!(child_depth.checked_sub(1), Some(parent_depth));
        count_node(child_depth, policy, &mut nodes)
    });

    assert_eq!(result.is_ok(), parent_depth < max_depth);
    assert_eq!(entered, parent_depth < usize::MAX);
    assert!(matches!(
        result,
        Ok(()) | Err(SdJwtEnvelopeError::ProcessingDepthExceeded)
    ));
    kani::cover!(parent_depth.checked_add(1) == Some(max_depth) && result.is_ok());
    kani::cover!(parent_depth == max_depth && entered && nodes == 0 && result.is_err());
    kani::cover!(parent_depth == usize::MAX && !entered && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn revealed_subtree_merge_rejects_a_digest_registered_by_any_earlier_tree() {
    let issuer: u8 = kani::any();
    let sibling: u8 = kani::any();
    let first: u8 = kani::any();
    let last: u8 = kani::any();
    kani::assume(issuer != sibling && first != last);
    // The abstract set contains at most two prior commitments plus the two
    // unique commitments collected from the new authenticated subtree.
    let mut seen = [Some(issuer), Some(sibling), None, None];
    let mut insert = |digest| {
        if seen.contains(&Some(digest)) {
            return false;
        }
        if let Some(slot) = seen.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(digest);
            return true;
        }
        assert!(false, "the finite set has room for both new commitments");
        false
    };
    let result = merge_disclosure_digests([first, last], &mut insert);
    let first_conflicts = first == issuer || first == sibling;
    let last_conflicts = last == issuer || last == sibling;

    assert_eq!(
        result,
        if first_conflicts || last_conflicts {
            Err(SdJwtEnvelopeError::DuplicateDigest)
        } else {
            Ok(())
        }
    );
    assert_eq!(
        seen,
        [
            Some(issuer),
            Some(sibling),
            (!first_conflicts).then_some(first),
            (!first_conflicts && !last_conflicts).then_some(last),
        ]
    );
    kani::cover!(first == issuer && result.is_err());
    kani::cover!(!first_conflicts && last == sibling && result.is_err());
    kani::cover!(result.is_ok());
}
