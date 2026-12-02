// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    apply_disclosure_pass, disclosure_pass_schedule, resolve_disclosure_dependencies,
    DisclosurePass, IetfSdJwtVcError, MAX_SD_JWT_DISCLOSURES,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn disclosure_retry_requires_a_strict_decrease_in_pending_slots() {
    const SLOTS: usize = 4;
    let initially_accepted: [bool; SLOTS] = kani::any();
    let ready: [bool; SLOTS] = kani::any();
    let reversed: bool = kani::any();
    let order = if reversed { [3, 2, 1, 0] } else { [0, 1, 2, 3] };
    let mut accepted = initially_accepted;
    let mut calls = [false; SLOTS];

    let result = apply_disclosure_pass(
        order.iter().map(|slot| (slot, slot)),
        &mut accepted,
        &mut |digest, index| {
            assert_eq!(*digest, index);
            let called = calls.get_mut(index).expect("fixture index");
            assert!(!*called);
            *called = true;
            Ok(*ready.get(index).expect("fixture index"))
        },
    );

    let mut before = 0;
    let mut after = 0;
    for (((was_accepted, is_ready), is_accepted), called) in initially_accepted
        .into_iter()
        .zip(ready)
        .zip(accepted)
        .zip(calls)
    {
        assert_eq!(called, !was_accepted);
        assert_eq!(is_accepted, was_accepted || is_ready);
        before += usize::from(!was_accepted);
        after += usize::from(!is_accepted);
    }

    assert!(after <= before);
    match result {
        Ok(DisclosurePass::Complete) => assert_eq!(after, 0),
        Ok(DisclosurePass::Retry) => {
            assert!(after > 0 && after < before);
        }
        Err(IetfSdJwtVcError::DisclosureDigestMismatch) => {
            assert!(after > 0 && after == before);
        }
        Err(_) => {
            assert!(false, "valid indices have no other failure path");
        }
    }
    kani::cover!(before == 0 && matches!(result, Ok(DisclosurePass::Complete)));
    kani::cover!(before > 0 && matches!(result, Ok(DisclosurePass::Complete)));
    kani::cover!(matches!(result, Ok(DisclosurePass::Retry)));
    kani::cover!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                IetfSdJwtVcError::DisclosureDigestMismatch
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
    let order = if reversed { [3, 2, 1, 0] } else { [0, 1, 2, 3] };
    let mut accepted = [false; LINKS];
    let mut prefix = 0;
    let mut attempts = 0;
    let result = resolve_disclosure_dependencies(
        order.iter().map(|slot| (slot, slot)),
        &mut accepted,
        |digest, index| {
            assert_eq!(*digest, index);
            attempts += 1;
            if index != prefix || prefix == reachable {
                return Ok(false);
            }
            prefix += 1;
            Ok(true)
        },
    );

    // A successful pass consumes at least one link. A stalled pass visits
    // the remaining links once, even when some parents were accepted earlier.
    assert_eq!(prefix, reachable);
    assert_eq!(result.is_ok(), reachable == LINKS);
    assert!(matches!(
        result,
        Ok(()) | Err(IetfSdJwtVcError::DisclosureDigestMismatch)
    ));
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
    if width > MAX_SD_JWT_DISCLOSURES {
        let result = result.as_ref().map_err(|reason| *reason);
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(IetfSdJwtVcError::InvalidCompactFormat)))
        );
        kani::cover!(width == MAX_SD_JWT_DISCLOSURES + 1 && result.is_err());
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
    // Each pass has a second scan over at most one acceptance flag per slot.
    assert!(visits * 2 <= 131_072);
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
