// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    apply_disclosure_pass, disclosure_pass_schedule, resolve_disclosure_dependencies,
    DisclosurePass, SdJwtEnvelopeError,
};
use crate::MAX_SD_JWT_DISCLOSURES;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Disclosure {
    digest: u8,
    child_digest: Option<u8>,
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn nested_disclosures_require_a_path_to_an_issuer_digest() {
    let root: u8 = kani::any();
    let first = symbolic_disclosure();
    let second = symbolic_disclosure();
    let reversed: bool = kani::any();
    let both_supplied: bool = kani::any();
    // Isolate reachability from duplicate detection in this harness. A
    // second harness checks that registration failures abort the traversal.
    kani::assume(first.digest != second.digest);
    kani::assume(first.child_digest.is_none() || first.child_digest == Some(second.digest));
    kani::assume(second.child_digest.is_none() || second.child_digest == Some(first.digest));
    let mut pending = if !both_supplied {
        [Some(first), None]
    } else if reversed {
        [Some(second), Some(first)]
    } else {
        [Some(first), Some(second)]
    };
    let mut reachable_from_first = None;
    let mut reachable_from_second = None;
    let mut first_accepted = false;
    let mut second_accepted = false;
    let result = resolve_disclosure_dependencies(&mut pending, |disclosure| {
        if disclosure.digest != root
            && reachable_from_first != Some(disclosure.digest)
            && reachable_from_second != Some(disclosure.digest)
        {
            return Ok(Some(disclosure));
        }
        if disclosure == first {
            assert!(!first_accepted);
            first_accepted = true;
            reachable_from_first = disclosure.child_digest;
        } else {
            assert!(both_supplied && disclosure == second && !second_accepted);
            second_accepted = true;
            reachable_from_second = disclosure.child_digest;
        }
        Ok(None)
    });

    // A shortest path in the two-disclosure graph is either a direct root
    // reference or a root reference followed by one disclosed edge.
    let first_reachable = first.digest == root
        || (both_supplied && second.digest == root && second.child_digest == Some(first.digest));
    let second_reachable = both_supplied
        && (second.digest == root
            || (first.digest == root && first.child_digest == Some(second.digest)));
    assert_eq!(first_accepted, first_reachable);
    assert_eq!(second_accepted, second_reachable);
    assert_eq!(
        result,
        if first_reachable && (!both_supplied || second_reachable) {
            Ok(())
        } else {
            Err(SdJwtEnvelopeError::UnmatchedDisclosure)
        }
    );

    kani::cover!(
        both_supplied
            && reversed
            && first.digest == root
            && first.child_digest.is_some()
            && result.is_ok(),
        "a child presented before its authenticated parent is retried"
    );
    kani::cover!(
        both_supplied
            && first.child_digest.is_some()
            && second.child_digest.is_some()
            && !first_accepted
            && !second_accepted
            && result.is_err(),
        "an unrooted cycle cannot authenticate either disclosure"
    );
    kani::cover!(!both_supplied && first.digest == root && result.is_ok());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn a_duplicate_digest_error_stops_disclosure_processing() {
    let duplicate_at_first: bool = kani::any();
    let mut visited_first = false;
    let mut visited_second = false;
    let result = resolve_disclosure_dependencies(&mut [Some(true), Some(false)], |first| {
        if first {
            visited_first = true;
        } else {
            visited_second = true;
        }
        if first == duplicate_at_first {
            return Err(SdJwtEnvelopeError::DuplicateDigest);
        }
        Ok(Some(first))
    });
    assert_eq!(
        ((result).err().map(IdentityReason::from)),
        Some(IdentityReason::from(SdJwtEnvelopeError::DuplicateDigest))
    );
    assert!(visited_first);
    assert_eq!(visited_second, !duplicate_at_first);
    kani::cover!(duplicate_at_first && !visited_second && result.is_err());
    kani::cover!(!duplicate_at_first && visited_second && result.is_err());
}

fn symbolic_disclosure() -> Disclosure {
    Disclosure {
        digest: kani::any(),
        child_digest: kani::any(),
    }
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn disclosure_retry_requires_a_strict_decrease_in_pending_slots() {
    const SLOTS: usize = 4;
    let initially_pending: [bool; SLOTS] = kani::any();
    let ready: [bool; SLOTS] = kani::any();
    let mut pending: [Option<usize>; SLOTS] = core::array::from_fn(|index| {
        initially_pending
            .get(index)
            .copied()
            .unwrap_or_default()
            .then_some(index)
    });
    let mut calls = [false; SLOTS];

    let result = apply_disclosure_pass(&mut pending, &mut |index| {
        let called = calls.get_mut(index).expect("fixture index");
        assert!(!*called);
        *called = true;
        let ready = *ready.get(index).expect("fixture index");
        Ok((!ready).then_some(index))
    });

    let mut before = 0;
    let mut after = 0;
    for (index, (((was_pending, is_ready), entry), called)) in initially_pending
        .into_iter()
        .zip(ready)
        .zip(pending)
        .zip(calls)
        .enumerate()
    {
        assert_eq!(called, was_pending);
        assert_eq!(entry, (was_pending && !is_ready).then_some(index));
        before += usize::from(was_pending);
        after += usize::from(entry.is_some());
    }

    assert!(after <= before);
    match result {
        Ok(DisclosurePass::Complete) => assert_eq!(after, 0),
        Ok(DisclosurePass::Retry) => {
            assert!(after > 0 && after < before);
        }
        Err(SdJwtEnvelopeError::UnmatchedDisclosure) => {
            assert!(after > 0 && after == before);
        }
        Err(_) => {
            assert!(false, "the fixture does not return a registration error");
        }
    }
    kani::cover!(before == 0 && matches!(result, Ok(DisclosurePass::Complete)));
    kani::cover!(before > 0 && matches!(result, Ok(DisclosurePass::Complete)));
    kani::cover!(matches!(result, Ok(DisclosurePass::Retry)));
    kani::cover!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                SdJwtEnvelopeError::UnmatchedDisclosure
            )))
    );
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn disclosure_dependencies_stop_at_the_first_stalled_pass() {
    const LINKS: usize = 4;
    let reachable: usize = kani::any();
    kani::assume(reachable <= LINKS);
    let reversed: bool = kani::any();
    let mut pending = if reversed {
        [Some(3), Some(2), Some(1), Some(0)]
    } else {
        [Some(0), Some(1), Some(2), Some(3)]
    };
    let mut prefix = 0;
    let mut attempts = 0;
    let result = resolve_disclosure_dependencies(&mut pending, |index| {
        attempts += 1;
        if index != prefix || prefix == reachable {
            return Ok(Some(index));
        }
        prefix += 1;
        Ok(None)
    });

    // A successful pass consumes at least one link. A stalled pass visits
    // the remaining links once, even when some parents were accepted earlier.
    assert_eq!(prefix, reachable);
    assert_eq!(
        result,
        if reachable == LINKS {
            Ok(())
        } else {
            Err(SdJwtEnvelopeError::UnmatchedDisclosure)
        }
    );
    let mut expected_attempts = LINKS;
    if reversed {
        for pass in 1..reachable {
            expected_attempts += LINKS - pass;
        }
        if reachable > 0 && reachable < LINKS {
            expected_attempts += LINKS - reachable;
        }
    } else if reachable > 0 && reachable < LINKS {
        expected_attempts += LINKS - reachable;
    }
    assert_eq!(attempts, expected_attempts);
    kani::cover!(reversed && reachable == LINKS && result.is_ok());
    kani::cover!(reversed && reachable == 2 && result.is_err());
    kani::cover!(!reversed && reachable == 0 && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn disclosure_pass_schedule_caps_total_slot_visits() {
    const MAX_SLOT_VISITS: usize = 65_536;
    let width: usize = kani::any();
    let result = disclosure_pass_schedule(width);
    let rejected = result.is_err();
    if width > MAX_SD_JWT_DISCLOSURES {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(SdJwtEnvelopeError::TooManyDisclosures)))
        );
        kani::cover!(width == MAX_SD_JWT_DISCLOSURES + 1 && rejected);
        return;
    }

    let mut passes = result.expect("a legal width has a schedule");
    let pass_count = passes.len();
    assert_eq!(pass_count, width.max(1));
    assert!(pass_count <= MAX_SD_JWT_DISCLOSURES);

    // Charge the whole fixed-width scan for every pass, even if a real
    // pass stops early or finds only empty or previously accepted slots.
    let visits = width * MAX_SD_JWT_DISCLOSURES;
    assert!(visits <= MAX_SLOT_VISITS);
    kani::cover!(width == MAX_SD_JWT_DISCLOSURES && visits == MAX_SLOT_VISITS);
    kani::cover!(width == 0 && pass_count == 1 && visits == 0);

    // The scheduler consumes one item of this range per scan. Check that
    // the range has exactly the remaining scans at every position.
    let current: usize = kani::any();
    kani::assume(current < pass_count);
    assert_eq!(passes.nth(current), Some(current));
    assert_eq!(passes.len() + current + 1, pass_count);
    kani::cover!(width == MAX_SD_JWT_DISCLOSURES && passes.len() == 0);
}
