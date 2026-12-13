// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::ops::Range;

use crate::sensitive::MAX_SD_JWT_DISCLOSURES;
use crate::IetfSdJwtVcError;

#[cfg(kani)]
mod depth_proof_tests;
#[cfg(kani)]
mod proof_tests;

pub(super) fn resolve_disclosure_dependencies<'a, Digest: 'a>(
    ordered: impl ExactSizeIterator<Item = (&'a Digest, &'a usize)> + Clone,
    accepted: &mut [bool],
    apply: impl FnMut(&Digest, usize) -> Result<bool, IetfSdJwtVcError>,
) -> Result<(), IetfSdJwtVcError> {
    if ordered.len() != accepted.len() {
        return Err(IetfSdJwtVcError::InvalidDisclosure);
    }
    let schedule = disclosure_pass_schedule(accepted.len())?;
    resolve_scheduled_disclosure_passes(schedule, ordered, accepted, apply)
}

fn resolve_scheduled_disclosure_passes<'a, Digest: 'a>(
    schedule: impl Iterator<Item = usize>,
    ordered: impl Iterator<Item = (&'a Digest, &'a usize)> + Clone,
    accepted: &mut [bool],
    mut apply: impl FnMut(&Digest, usize) -> Result<bool, IetfSdJwtVcError>,
) -> Result<(), IetfSdJwtVcError> {
    for _ in schedule {
        if let DisclosurePass::Complete =
            apply_disclosure_pass(ordered.clone(), accepted, &mut apply)?
        {
            return Ok(());
        }
    }
    Err(IetfSdJwtVcError::DisclosureDigestMismatch)
}

fn disclosure_pass_schedule(slot_count: usize) -> Result<Range<usize>, IetfSdJwtVcError> {
    if slot_count > MAX_SD_JWT_DISCLOSURES {
        return Err(IetfSdJwtVcError::InvalidCompactFormat);
    }
    // Each retry consumes at least one slot and leaves another pending.
    // A nonempty index therefore needs at most one pass per original slot.
    Ok(0..slot_count.max(1))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DisclosurePass {
    Complete,
    Retry,
}

fn apply_disclosure_pass<'a, Digest: 'a>(
    ordered: impl Iterator<Item = (&'a Digest, &'a usize)>,
    accepted: &mut [bool],
    apply: &mut impl FnMut(&Digest, usize) -> Result<bool, IetfSdJwtVcError>,
) -> Result<DisclosurePass, IetfSdJwtVcError> {
    let mut progressed = false;
    // The accepted bitmap bounds both the digest scan and the completion
    // check. Use the same width even if an internal iterator is malformed.
    for (digest, &index) in ordered.take(accepted.len()) {
        let flag = accepted
            .get_mut(index)
            .ok_or(IetfSdJwtVcError::InvalidDisclosure)?;
        if !*flag && apply(digest, index)? {
            *flag = true;
            progressed = true;
        }
    }

    // Only accepting a disclosure can register a digest that was unavailable
    // earlier in this pass. Every retry therefore shrinks the pending set.
    if accepted.iter().all(|flag| *flag) {
        Ok(DisclosurePass::Complete)
    } else if progressed {
        Ok(DisclosurePass::Retry)
    } else {
        Err(IetfSdJwtVcError::DisclosureDigestMismatch)
    }
}
