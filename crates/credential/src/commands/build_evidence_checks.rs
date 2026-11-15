// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn holder_binding_check(
    evidence: Option<Result<(), CredentialError>>,
    required: bool,
) -> CredentialCheckResult {
    subject_or_signature_check(CredentialCheckName::HolderBinding, evidence, required)
}

fn signature_check(
    evidence: Option<Result<(), CredentialError>>,
    required: bool,
) -> CredentialCheckResult {
    subject_or_signature_check(CredentialCheckName::Signature, evidence, required)
}

fn subject_or_signature_check(
    name: CredentialCheckName,
    evidence: Option<Result<(), CredentialError>>,
    required: bool,
) -> CredentialCheckResult {
    match evidence {
        // Once supplied, issuer and holder checks always contribute to the
        // decision. The policy controls what to do when evidence is absent.
        Some(Ok(())) => pass(name, true),
        Some(Err(error)) => fail_with_code(name, code_from_error(&error)),
        None => skipped_or_indeterminate(name, required),
    }
}

fn status_evidence_check(
    now_unix: i64,
    required: bool,
    verify: impl FnOnce(u64) -> Result<(), CredentialError>,
) -> CredentialCheckResult {
    match u64::try_from(now_unix) {
        Ok(now_unix) => match verify(now_unix) {
            Ok(()) => pass(CredentialCheckName::Status, required),
            Err(error) => fail_with_code(CredentialCheckName::Status, code_from_error(&error)),
        },
        Err(_) => CredentialCheckResult {
            name: CredentialCheckName::Status,
            outcome: CredentialCheckOutcome::Fail,
            severity: CredentialCheckSeverity::Error,
            code: CredentialCheckCode::InvalidVerificationTime,
            mandatory: required,
        },
    }
}

fn add_time_checks(
    valid_from: i64,
    valid_until: i64,
    now_unix: i64,
    checks: &mut Vec<CredentialCheckResult>,
) {
    if now_unix < valid_from {
        checks.push(CredentialCheckResult {
            name: CredentialCheckName::NotBefore,
            outcome: CredentialCheckOutcome::Fail,
            severity: CredentialCheckSeverity::Error,
            code: CredentialCheckCode::NotYetValid,
            mandatory: true,
        });
    } else {
        checks.push(pass(CredentialCheckName::NotBefore, true));
    }

    if now_unix >= valid_until {
        checks.push(CredentialCheckResult {
            name: CredentialCheckName::Expiration,
            outcome: CredentialCheckOutcome::Fail,
            severity: CredentialCheckSeverity::Error,
            code: CredentialCheckCode::Expired,
            mandatory: true,
        });
    } else {
        checks.push(pass(CredentialCheckName::Expiration, true));
    }
}
