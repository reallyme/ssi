// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    add_time_checks, apply_requested_checks, decision_from_checks, holder_binding_check,
    local_policy_checks, pass, signature_check, status_evidence_check, CredentialCheckCode,
    CredentialCheckName, CredentialCheckOutcome, CredentialCheckResult, CredentialCheckSeverity,
    CredentialDecision, CredentialValidationPolicy,
};
use crate::{
    CredentialError, CredentialInvalidReason, CredentialSignatureReason, CredentialStatusReason,
};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn requested_credential_checks_preserve_mandatory_blockers() {
    let name: CredentialCheckName = kani::any();
    kani::assume(name != CredentialCheckName::Signature);
    let outcome: CredentialCheckOutcome = kani::any();
    let mandatory: bool = kani::any();
    let promote: bool = kani::any();
    let selected = [if promote {
        name
    } else {
        CredentialCheckName::Signature
    }];
    let signature = pass(CredentialCheckName::Signature, true);
    let original = CredentialCheckResult {
        name,
        outcome,
        severity: CredentialCheckSeverity::Info,
        code: CredentialCheckCode::EvidenceRequired,
        mandatory,
    };
    let mut checks = vec![signature.clone(), original.clone()];
    apply_requested_checks(&mut checks, &selected);

    let remains_mandatory = mandatory || promote;
    if remains_mandatory {
        let row = checks.get(1).expect("mandatory row");
        let promoted_skip = promote && outcome == CredentialCheckOutcome::Skipped;
        assert_eq!(checks.len(), 2);
        assert!(row.mandatory);
        assert_eq!(row.name, original.name);
        assert_eq!(row.code, original.code);
        assert_eq!(
            row.outcome,
            if promoted_skip {
                CredentialCheckOutcome::Indeterminate
            } else {
                outcome
            }
        );
        assert_eq!(
            row.severity,
            if promoted_skip {
                CredentialCheckSeverity::Warning
            } else {
                original.severity
            }
        );
    } else {
        assert_eq!(checks.len(), 1);
    }
    assert_eq!(checks.first(), Some(&signature));
    let decision = decision_from_checks(&checks);
    assert_eq!(
        decision,
        match (remains_mandatory, outcome) {
            (true, CredentialCheckOutcome::Fail) => CredentialDecision::Deny,
            (true, CredentialCheckOutcome::Skipped | CredentialCheckOutcome::Indeterminate) => {
                CredentialDecision::Indeterminate
            }
            _ => CredentialDecision::Allow,
        }
    );
    kani::cover!(mandatory && !promote && decision == CredentialDecision::Deny);
    kani::cover!(mandatory && !promote && decision == CredentialDecision::Indeterminate);
    kani::cover!(
        !mandatory
            && promote
            && outcome == CredentialCheckOutcome::Skipped
            && decision == CredentialDecision::Indeterminate
    );
    kani::cover!(
        !mandatory
            && !promote
            && outcome == CredentialCheckOutcome::Fail
            && decision == CredentialDecision::Allow
    );
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn holder_evidence_is_mapped_before_credential_acceptance() {
    let evidence: Option<bool> = kani::any();
    let required: bool = kani::any();
    let requested: bool = kani::any();
    let holder = holder_binding_check(
        evidence.map(|verified| {
            if verified {
                Ok(())
            } else {
                Err(CredentialError::InvalidInput(
                    CredentialInvalidReason::PrivateBundleEnvelopeMismatch,
                ))
            }
        }),
        required,
    );
    assert_eq!(holder.name, CredentialCheckName::HolderBinding);
    assert_eq!(holder.mandatory, required || evidence.is_some());
    assert_eq!(
        holder.code,
        match evidence {
            Some(true) => CredentialCheckCode::Ok,
            Some(false) => CredentialCheckCode::InvalidCredential,
            None => CredentialCheckCode::EvidenceRequired,
        }
    );
    let mut checks = vec![signature_check(Some(Ok(())), true), holder];
    let selected = if requested {
        CredentialCheckName::HolderBinding
    } else {
        CredentialCheckName::Signature
    };
    apply_requested_checks(&mut checks, &[selected]);
    let decision = decision_from_checks(&checks);
    assert_eq!(
        decision,
        match (evidence, required || requested) {
            (Some(false), _) => CredentialDecision::Deny,
            (None, true) => CredentialDecision::Indeterminate,
            _ => CredentialDecision::Allow,
        }
    );
    kani::cover!(
        evidence == Some(false) && !required && !requested && decision == CredentialDecision::Deny
    );
    kani::cover!(
        evidence.is_none()
            && required
            && !requested
            && decision == CredentialDecision::Indeterminate
    );
    kani::cover!(evidence == Some(true) && required && decision == CredentialDecision::Allow);
}

#[derive(Clone, Copy, kani::Arbitrary)]
enum StatusEvidence {
    Good,
    Revoked,
    Suspended,
    Expired,
    Invalid,
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn adverse_status_evidence_blocks_a_valid_issuer_signature() {
    let now: i64 = kani::any();
    let required: bool = kani::any();
    let evidence: StatusEvidence = kani::any();
    let mut called = false;
    let status = status_evidence_check(now, required, |observed| {
        called = true;
        assert_eq!(i64::try_from(observed), Ok(now));
        match evidence {
            StatusEvidence::Good => Ok(()),
            StatusEvidence::Revoked => {
                Err(CredentialError::Status(CredentialStatusReason::Revoked))
            }
            StatusEvidence::Suspended => {
                Err(CredentialError::Status(CredentialStatusReason::Suspended))
            }
            StatusEvidence::Expired => {
                Err(CredentialError::Status(CredentialStatusReason::Expired))
            }
            StatusEvidence::Invalid => Err(CredentialError::Status(
                CredentialStatusReason::InvalidEvidence,
            )),
        }
    });
    assert_eq!(called, now >= 0);
    assert_eq!(status.name, CredentialCheckName::Status);
    let code = if now < 0 {
        CredentialCheckCode::InvalidVerificationTime
    } else {
        match evidence {
            StatusEvidence::Good => CredentialCheckCode::Ok,
            StatusEvidence::Revoked => CredentialCheckCode::Revoked,
            StatusEvidence::Suspended => CredentialCheckCode::Suspended,
            StatusEvidence::Expired => CredentialCheckCode::Expired,
            StatusEvidence::Invalid => CredentialCheckCode::InvalidStatusEvidence,
        }
    };
    let failed = code != CredentialCheckCode::Ok;
    assert_eq!(status.code, code);
    assert_eq!(status.mandatory, required || (now >= 0 && failed));

    let mut checks = vec![signature_check(Some(Ok(())), true), status];
    apply_requested_checks(&mut checks, &[CredentialCheckName::Signature]);
    let decision = decision_from_checks(&checks);
    assert_eq!(
        decision,
        if failed && (now >= 0 || required) {
            CredentialDecision::Deny
        } else {
            CredentialDecision::Allow
        }
    );
    kani::cover!(
        code == CredentialCheckCode::Revoked && !required && decision == CredentialDecision::Deny
    );
    kani::cover!(code == CredentialCheckCode::Suspended && decision == CredentialDecision::Deny);
    kani::cover!(code == CredentialCheckCode::Expired && decision == CredentialDecision::Deny);
    kani::cover!(
        code == CredentialCheckCode::InvalidStatusEvidence && decision == CredentialDecision::Deny
    );
    kani::cover!(now < 0 && required && decision == CredentialDecision::Deny);
    kani::cover!(
        code == CredentialCheckCode::Ok && required && decision == CredentialDecision::Allow
    );
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(8)]
fn missing_local_evidence_and_invalid_time_block_credential_acceptance() {
    let valid_from: i64 = kani::any();
    let valid_until: i64 = kani::any();
    kani::assume(0 <= valid_from && valid_from < valid_until);
    let now: i64 = kani::any();
    let needs_status: bool = kani::any();
    let needs_trust: bool = kani::any();
    let needs_policy: bool = kani::any();
    let issuer: Option<bool> = kani::any();
    let signature = signature_check(
        issuer.map(|verified| {
            if verified {
                Ok(())
            } else {
                Err(CredentialError::Signature(
                    CredentialSignatureReason::VerificationFailed,
                ))
            }
        }),
        true,
    );
    assert_eq!(signature.name, CredentialCheckName::Signature);
    assert_eq!(
        signature.outcome,
        match issuer {
            Some(true) => CredentialCheckOutcome::Pass,
            Some(false) => CredentialCheckOutcome::Fail,
            None => CredentialCheckOutcome::Indeterminate,
        }
    );

    let policy = CredentialValidationPolicy {
        require_status: needs_status,
        require_trust_chain: needs_trust,
        require_policy: needs_policy,
        ..CredentialValidationPolicy::default()
    };
    let rows = local_policy_checks(policy);
    let expected = [
        (CredentialCheckName::Status, needs_status),
        (CredentialCheckName::TrustChain, needs_trust),
        (CredentialCheckName::Policy, needs_policy),
    ];
    for (row, (name, required)) in rows.iter().zip(expected) {
        assert_eq!(row.name, name);
        assert_eq!(row.mandatory, required);
        assert_eq!(
            row.outcome,
            if required {
                CredentialCheckOutcome::Indeterminate
            } else {
                CredentialCheckOutcome::Skipped
            }
        );
        assert_eq!(row.code, CredentialCheckCode::EvidenceRequired);
    }
    let mut checks = Vec::with_capacity(6);
    checks.push(signature);
    checks.extend(rows);
    add_time_checks(valid_from, valid_until, now, &mut checks);
    let decision = decision_from_checks(&checks);
    assert_eq!(
        decision,
        if issuer == Some(false) || now < valid_from || now >= valid_until {
            CredentialDecision::Deny
        } else if issuer.is_none() || needs_status || needs_trust || needs_policy {
            CredentialDecision::Indeterminate
        } else {
            CredentialDecision::Allow
        }
    );
    kani::cover!(
        issuer == Some(true) && needs_status && decision == CredentialDecision::Indeterminate
    );
    kani::cover!(
        issuer == Some(true) && needs_trust && decision == CredentialDecision::Indeterminate
    );
    kani::cover!(
        issuer == Some(true) && needs_policy && decision == CredentialDecision::Indeterminate
    );
    kani::cover!(
        issuer == Some(true) && now == valid_until && decision == CredentialDecision::Deny
    );
    kani::cover!(issuer == Some(true) && now < valid_from && decision == CredentialDecision::Deny);
    kani::cover!(
        issuer == Some(true) && now == valid_from && decision == CredentialDecision::Allow
    );
}
