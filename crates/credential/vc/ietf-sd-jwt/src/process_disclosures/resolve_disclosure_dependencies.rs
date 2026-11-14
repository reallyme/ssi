// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::IetfSdJwtVcError;

#[cfg(kani)]
mod proof_tests;

pub(super) fn resolve_disclosure_dependencies<'a, Digest: 'a>(
    ordered: impl Iterator<Item = (&'a Digest, &'a usize)> + Clone,
    accepted: &mut [bool],
    mut apply: impl FnMut(&Digest, usize) -> Result<bool, IetfSdJwtVcError>,
) -> Result<(), IetfSdJwtVcError> {
    loop {
        if let DisclosurePass::Complete =
            apply_disclosure_pass(ordered.clone(), accepted, &mut apply)?
        {
            return Ok(());
        }
    }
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
    for (digest, &index) in ordered {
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
