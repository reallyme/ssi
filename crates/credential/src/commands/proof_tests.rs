// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    decision_from_checks, CredentialCheckCode, CredentialCheckName, CredentialCheckOutcome,
    CredentialCheckResult, CredentialCheckSeverity, CredentialDecision,
};

// The local credential validation entry points construct at most 22 check results.
const MAX_COMMAND_CHECKS: usize = 22;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(24)]
fn credential_allow_requires_authenticated_signature_and_satisfied_mandatory_checks() {
    let results: [CredentialCheckResult; MAX_COMMAND_CHECKS] =
        core::array::from_fn(|_| CredentialCheckResult {
            name: if kani::any() {
                CredentialCheckName::Signature
            } else {
                // Every non-signature name has the same aggregation semantics.
                CredentialCheckName::TrustChain
            },
            outcome: kani::any(),
            severity: CredentialCheckSeverity::Info,
            code: CredentialCheckCode::Ok,
            mandatory: kani::any(),
        });
    let len: usize = kani::any();
    kani::assume(len <= MAX_COMMAND_CHECKS);
    let Some(checks) = results.get(..len) else {
        assert!(false, "the symbolic length must select a prefix");
        return;
    };

    let authenticated = checks.iter().any(|check| {
        check.name == CredentialCheckName::Signature
            && check.outcome == CredentialCheckOutcome::Pass
    });
    let denied = checks
        .iter()
        .any(|check| check.mandatory && check.outcome == CredentialCheckOutcome::Fail);
    let satisfied = checks.iter().filter(|check| check.mandatory).all(|check| {
        matches!(
            check.outcome,
            CredentialCheckOutcome::Pass | CredentialCheckOutcome::NotApplicable
        )
    });
    let decision = decision_from_checks(checks);
    assert_eq!(
        decision,
        match (denied, authenticated && satisfied) {
            (true, _) => CredentialDecision::Deny,
            (false, true) => CredentialDecision::Allow,
            (false, false) => CredentialDecision::Indeterminate,
        }
    );
    kani::cover!(len == MAX_COMMAND_CHECKS && decision == CredentialDecision::Allow);
    kani::cover!(
        satisfied && !authenticated && decision == CredentialDecision::Indeterminate,
        "all applicable mandatory checks can be resolved while authentication remains absent"
    );
    kani::cover!(
        authenticated
            && checks.last().is_some_and(|check| {
                check.name == CredentialCheckName::TrustChain
                    && check.mandatory
                    && check.outcome == CredentialCheckOutcome::Fail
            })
            && decision == CredentialDecision::Deny,
        "a passing signature cannot substitute for required trust"
    );
}
