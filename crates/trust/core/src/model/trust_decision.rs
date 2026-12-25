// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::X509Chain;

use super::{TrustDecision, TrustEvidence, TrustFailureReason, TrustOutcome};

include!("generated/trust_decision_methods_api.rs");

impl TrustDecision {
    const fn outcome_impl(&self) -> TrustOutcome {
        self.outcome
    }

    const fn is_accepted_impl(&self) -> bool {
        self.accepted
    }

    const fn chain_impl(&self) -> Option<&X509Chain> {
        self.chain.as_ref()
    }

    fn failures_impl(&self) -> &[TrustFailureReason] {
        &self.failures
    }

    const fn evidence_impl(&self) -> &TrustEvidence {
        &self.evidence
    }
}
