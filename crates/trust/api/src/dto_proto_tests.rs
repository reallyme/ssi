// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::indexing_slicing)]

use super::{TrustDecision, TrustDecisionEvidence, TrustDecisionFailure, TrustSourceEvidence};
use core::any::TypeId;

#[test]
fn compatibility_receipts_are_the_public_receipt_types() {
    assert_eq!(
        TypeId::of::<TrustDecision>(),
        TypeId::of::<reallyme_trust::TrustDecision>()
    );
    assert_eq!(
        TypeId::of::<TrustDecisionEvidence>(),
        TypeId::of::<reallyme_trust::TrustDecisionEvidence>()
    );
    assert_eq!(
        TypeId::of::<TrustDecisionFailure>(),
        TypeId::of::<reallyme_trust::TrustDecisionFailure>()
    );
    assert_eq!(
        TypeId::of::<TrustSourceEvidence>(),
        TypeId::of::<reallyme_trust::TrustSourceEvidence>()
    );
}

#[test]
fn compatibility_evidence_inherits_public_redaction() {
    let source = TrustSourceEvidence {
        source_id: [1; 32],
        snapshot_id: [2; 32],
    };
    let debug = format!("{source:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("1, 1"));
}
