// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::ops::Range;

use crate::compact::validate_disclosure_count;
use crate::SdJwtEnvelopeError;

#[cfg(kani)]
mod depth_proof_tests;
#[cfg(kani)]
mod proof_tests;

/// Retry deferred disclosures only after a successful application could
/// have made their authenticated digest reachable. Consumed slots stay
/// empty, so a retry preserves presentation order without reallocating.
pub(super) fn resolve_disclosure_dependencies<T>(
    pending: &mut [Option<T>],
    apply: impl FnMut(T) -> Result<Option<T>, SdJwtEnvelopeError>,
) -> Result<(), SdJwtEnvelopeError> {
    let schedule = disclosure_pass_schedule(pending.len())?;
    resolve_scheduled_disclosure_passes(schedule, pending, apply)
}

fn resolve_scheduled_disclosure_passes<T>(
    schedule: impl Iterator<Item = usize>,
    pending: &mut [Option<T>],
    mut apply: impl FnMut(T) -> Result<Option<T>, SdJwtEnvelopeError>,
) -> Result<(), SdJwtEnvelopeError> {
    for _ in schedule {
        if let DisclosurePass::Complete = apply_disclosure_pass(pending, &mut apply)? {
            return Ok(());
        }
    }
    Err(SdJwtEnvelopeError::UnmatchedDisclosure)
}

fn disclosure_pass_schedule(slot_count: usize) -> Result<Range<usize>, SdJwtEnvelopeError> {
    validate_disclosure_count(slot_count)?;
    // Each pass scans the fixed-width slice at most once. A retry consumes
    // at least one slot and leaves another pending, so a nonempty slice
    // needs at most one pass per original slot, including the final pass.
    Ok(0..slot_count.max(1))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DisclosurePass {
    Complete,
    Retry,
}

fn apply_disclosure_pass<T>(
    pending: &mut [Option<T>],
    apply: &mut impl FnMut(T) -> Result<Option<T>, SdJwtEnvelopeError>,
) -> Result<DisclosurePass, SdJwtEnvelopeError> {
    let mut progressed = false;
    let mut has_deferred = false;
    for slot in pending {
        let Some(disclosure) = slot.take() else {
            continue;
        };
        *slot = apply(disclosure)?;
        progressed |= slot.is_none();
        has_deferred |= slot.is_some();
    }
    // Every retry has fewer pending slots. With deferred slots and no
    // acceptance, no newly registered commitment can unblock another pass.
    match (has_deferred, progressed) {
        (false, _) => Ok(DisclosurePass::Complete),
        (true, true) => Ok(DisclosurePass::Retry),
        (true, false) => Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    }
}
