// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    validate_decision_semantics, TrustDecision, TrustDecisionEvidence, TrustDecisionFailure,
    TrustDecisionOutcome, TrustProtoError, MAX_TRUST_DECISION_FAILURES,
    MAX_TRUST_DECISION_PATH_CERTIFICATES,
};

impl TrustDecision {
    /// Admit an adapter receipt through the same validation as a protobuf receipt.
    pub fn from_parts(
        outcome: TrustDecisionOutcome,
        failures: Vec<TrustDecisionFailure>,
        evidence: TrustDecisionEvidence,
    ) -> Result<Self, TrustProtoError> {
        if failures.len() > MAX_TRUST_DECISION_FAILURES
            || evidence.certificate_status.len() > MAX_TRUST_DECISION_PATH_CERTIFICATES
            || evidence.selected_path_certificate_sha256.len()
                > MAX_TRUST_DECISION_PATH_CERTIFICATES
        {
            return Err(TrustProtoError::ResourceLimit);
        }
        let decision = Self {
            accepted: outcome == TrustDecisionOutcome::Trusted,
            outcome,
            failures,
            evidence,
        };
        // Fixed-size domain fields already enforce the wire representation's
        // length bounds. Reuse semantic admission without copying linkable
        // evidence into a temporary transport allocation.
        validate_decision_semantics(&decision)?;
        Ok(decision)
    }
}
