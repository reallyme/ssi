// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    release_allowed, CredentialCheckCode, CredentialCheckName, CredentialCheckOutcome,
    CredentialDecision, CredentialValidationResult,
};
use crate::{CredentialCheckResult, CredentialCheckSeverity, CredentialStatusValue};

#[test]
fn allow_report_without_both_successful_evidence_checks_withholds_claims() {
    let check = |name, outcome, code| CredentialCheckResult {
        name,
        outcome,
        code,
        mandatory: false,
        severity: CredentialCheckSeverity::Info,
    };
    let signature = check(
        CredentialCheckName::Signature,
        CredentialCheckOutcome::Pass,
        CredentialCheckCode::Ok,
    );
    let holder = check(
        CredentialCheckName::HolderBinding,
        CredentialCheckOutcome::Pass,
        CredentialCheckCode::Ok,
    );
    let report = |checks| CredentialValidationResult {
        valid: true,
        decision: CredentialDecision::Allow,
        checks,
        status: CredentialStatusValue::Unknown,
    };
    assert!(!release_allowed(&report(vec![holder.clone()])));
    assert!(!release_allowed(&report(vec![
        holder.clone(),
        check(
            CredentialCheckName::Signature,
            CredentialCheckOutcome::Skipped,
            CredentialCheckCode::EvidenceRequired
        )
    ])));
    assert!(!release_allowed(&report(vec![
        signature.clone(),
        check(
            CredentialCheckName::HolderBinding,
            CredentialCheckOutcome::Fail,
            CredentialCheckCode::InvalidCredential
        )
    ])));
    assert!(release_allowed(&report(vec![signature, holder])));
}
