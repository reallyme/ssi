// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::SdJwtEnvelopeError;

#[cfg(kani)]
mod proof_tests;

/// Retry deferred disclosures only after a successful application could
/// have made their authenticated digest reachable. Consumed slots stay
/// empty, so a retry preserves presentation order without reallocating.
pub(super) fn resolve_disclosure_dependencies<T>(
    pending: &mut [Option<T>],
    mut apply: impl FnMut(T) -> Result<Option<T>, SdJwtEnvelopeError>,
) -> Result<(), SdJwtEnvelopeError> {
    loop {
        let mut progressed = false;
        let mut has_deferred = false;
        for slot in pending.iter_mut() {
            let Some(disclosure) = slot.take() else {
                continue;
            };
            *slot = apply(disclosure)?;
            progressed |= slot.is_none();
            has_deferred |= slot.is_some();
        }
        if !has_deferred {
            return Ok(());
        }
        if !progressed {
            return Err(SdJwtEnvelopeError::UnmatchedDisclosure);
        }
    }
}
