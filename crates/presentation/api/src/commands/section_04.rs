// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/section_04_methods_api.rs");

impl PresentationVerificationResult {
    const fn is_valid_impl(&self) -> bool {
        self.valid
    }

    const fn decision_impl(&self) -> PresentationDecision {
        self.decision
    }

    fn presentation_checks_impl(&self) -> &[PresentationCheckResult] {
        self.presentation_checks.as_slice()
    }

    fn credential_results_impl(&self) -> &[PresentationCredentialResult] {
        self.credential_results.as_slice()
    }

    fn disclosed_claims_impl(&self) -> &[PresentationDisclosureFact] {
        self.disclosed_claims.as_slice()
    }

    fn warnings_impl(&self) -> &[PresentationCommandIssue] {
        self.warnings.as_slice()
    }

    fn errors_impl(&self) -> &[PresentationCommandIssue] {
        self.errors.as_slice()
    }
}
