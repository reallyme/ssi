// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::{
    apply_requested_checks, optional_bool_check, pass, status_check, PresentationCheckCode,
    PresentationCheckName, PresentationStatusFact,
};
use super::{decision_from_checks, PresentationCheckOutcome, PresentationDecision};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn adverse_status_survives_presentation_report_filtering() {
    let status = kani::any::<bool>().then(|| PresentationStatusFact {
        checked: kani::any(),
        revoked: kani::any(),
        suspended: kani::any(),
        age_seconds: kani::any(),
    });
    let policy_requires_status: bool = kani::any();
    let explicitly_requested: bool = kani::any();
    let check = status_check(status, policy_requires_status);
    assert_eq!(check.name, PresentationCheckName::CredentialStatus);

    let adverse = status.is_some_and(|fact| fact.revoked || fact.suspended);
    let positive = status.is_some_and(|fact| fact.checked) && !adverse;
    if adverse {
        assert!(check.mandatory);
        assert_eq!(check.code, PresentationCheckCode::InvalidCredentialStatus);
    }
    if !adverse && !positive {
        assert_eq!(check.code, PresentationCheckCode::EvidenceRequired);
    }

    // Selecting only the signature for the report must preserve a mandatory
    // status failure, even when the original policy made status optional.
    let requested = if explicitly_requested {
        PresentationCheckName::CredentialStatus
    } else {
        PresentationCheckName::Signature
    };
    let mut checks = vec![pass(PresentationCheckName::Signature, true), check];
    apply_requested_checks(&mut checks, &[requested]);
    let decision = decision_from_checks(&checks);
    assert_eq!(
        decision,
        match (
            adverse,
            positive,
            policy_requires_status || explicitly_requested
        ) {
            (true, _, _) => PresentationDecision::Deny,
            (false, false, true) => PresentationDecision::Indeterminate,
            _ => PresentationDecision::Allow,
        }
    );
    kani::cover!(
        status.is_some_and(|fact| !fact.checked && fact.revoked)
            && !policy_requires_status
            && !explicitly_requested
            && decision == PresentationDecision::Deny
    );
    kani::cover!(
        status.is_none()
            && !policy_requires_status
            && explicitly_requested
            && decision == PresentationDecision::Indeterminate
    );
    kani::cover!(positive && policy_requires_status && decision == PresentationDecision::Allow);
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn negative_trust_evidence_survives_presentation_report_filtering() {
    let name = if kani::any() {
        PresentationCheckName::IssuerTrust
    } else {
        PresentationCheckName::WalletTrust
    };
    let trust: Option<bool> = kani::any();
    let explicitly_requested: bool = kani::any();
    let check = optional_bool_check(name, trust, false, PresentationCheckCode::InvalidTrust);
    assert_eq!(check.name, name);
    if trust == Some(false) {
        assert!(check.mandatory);
        assert_eq!(check.outcome, PresentationCheckOutcome::Fail);
        assert_eq!(check.code, PresentationCheckCode::InvalidTrust);
    }

    let requested = if explicitly_requested {
        name
    } else {
        PresentationCheckName::Signature
    };
    let mut checks = vec![pass(PresentationCheckName::Signature, true), check];
    apply_requested_checks(&mut checks, &[requested]);
    let decision = decision_from_checks(&checks);
    assert_eq!(
        decision,
        match (trust, explicitly_requested) {
            (Some(false), _) => PresentationDecision::Deny,
            (None, true) => PresentationDecision::Indeterminate,
            _ => PresentationDecision::Allow,
        }
    );
    kani::cover!(
        trust == Some(false) && !explicitly_requested && decision == PresentationDecision::Deny
    );
    kani::cover!(
        trust.is_none() && explicitly_requested && decision == PresentationDecision::Indeterminate
    );
    kani::cover!(
        trust == Some(true) && explicitly_requested && decision == PresentationDecision::Allow
    );
}
