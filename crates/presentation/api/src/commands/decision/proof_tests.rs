// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::{
    apply_requested_checks, PresentationCheckCode, PresentationCheckName, PresentationCheckSeverity,
};
use super::{
    decision_from_checks, PresentationCheckOutcome, PresentationCheckResult, PresentationDecision,
};

// The command constructs 15 check results before filtering them.
const MAX_COMMAND_CHECKS: usize = 15;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(17)]
fn decision_matches_policy_for_command_sized_reports() {
    let results: [PresentationCheckResult; MAX_COMMAND_CHECKS] =
        core::array::from_fn(|_| symbolic_check(PresentationCheckName::Signature));
    let len: usize = kani::any();
    kani::assume(len <= MAX_COMMAND_CHECKS);
    let Some(checks) = results.get(..len) else {
        assert!(false, "the symbolic length must select a prefix");
        return;
    };

    let failed = checks
        .iter()
        .any(|check| check.outcome == PresentationCheckOutcome::Fail);
    let unresolved = checks
        .iter()
        .any(|check| check.mandatory && check.outcome != PresentationCheckOutcome::Pass);
    let decision = decision_from_checks(checks);

    assert_eq!(
        decision,
        match (failed, unresolved) {
            (true, _) => PresentationDecision::Deny,
            (false, true) => PresentationDecision::Indeterminate,
            (false, false) => PresentationDecision::Allow,
        }
    );
    kani::cover!(len == MAX_COMMAND_CHECKS && decision == PresentationDecision::Allow);
    kani::cover!(decision == PresentationDecision::Indeterminate);
    kani::cover!(
        checks.last().is_some_and(|check| {
            !check.mandatory && check.outcome == PresentationCheckOutcome::Fail
        }) && decision == PresentationDecision::Deny,
        "a retained optional failure can deny even at the end of a report"
    );
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn requested_issuer_trust_cannot_be_replaced_by_a_passing_signature() {
    let mut signature = symbolic_check(PresentationCheckName::Signature);
    signature.outcome = PresentationCheckOutcome::Pass;
    signature.mandatory = true;
    let status = symbolic_check(PresentationCheckName::CredentialStatus);
    let issuer_trust = symbolic_check(PresentationCheckName::IssuerTrust);
    let mut checks = vec![signature, status.clone(), issuer_trust.clone()];

    apply_requested_checks(&mut checks, &[PresentationCheckName::IssuerTrust]);

    assert_eq!(checks.contains(&status), status.mandatory);
    assert!(checks.iter().any(|check| {
        check.name == PresentationCheckName::IssuerTrust
            && check.mandatory
            && check.outcome
                == match issuer_trust.outcome {
                    PresentationCheckOutcome::Skipped => PresentationCheckOutcome::Indeterminate,
                    other => other,
                }
    }));
    let decision = decision_from_checks(&checks);
    kani::cover!(
        !issuer_trust.mandatory
            && issuer_trust.outcome == PresentationCheckOutcome::Skipped
            && decision == PresentationDecision::Indeterminate
    );
    kani::cover!(decision == PresentationDecision::Allow);
    assert!(
        decision != PresentationDecision::Allow
            || issuer_trust.outcome == PresentationCheckOutcome::Pass
    );
}

fn symbolic_check(name: PresentationCheckName) -> PresentationCheckResult {
    PresentationCheckResult {
        name,
        outcome: kani::any(),
        severity: PresentationCheckSeverity::Info,
        code: PresentationCheckCode::Ok,
        mandatory: kani::any(),
    }
}
