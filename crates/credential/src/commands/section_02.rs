// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Validate a credential using complete local issuer-signature and status evidence.
pub fn validate_credential_with_evidence(
    input: &CredentialEvidenceValidationInput<'_>,
) -> CredentialValidationResult {
    let mut checks = Vec::new();

    match validate_credential_envelope(input.envelope) {
        Ok(()) => {
            checks.push(pass(CredentialCheckName::Structure, true));
            checks.push(pass(CredentialCheckName::Format, true));
            checks.push(pass(CredentialCheckName::Issuer, true));
            checks.push(pass(CredentialCheckName::SubjectBinding, true));
            checks.push(pass(CredentialCheckName::Claims, true));
        }
        Err(error) => {
            checks.push(fail_with_code(
                CredentialCheckName::Structure,
                code_from_error(&error),
            ));
            return CredentialValidationResult {
                valid: false,
                decision: CredentialDecision::Deny,
                checks,
                status: status_from_error(&error),
            };
        }
    }

    checks.push(holder_binding_check(
        input
            .subject_bundle
            .map(|bundle| validate_credential_with_bundle(input.envelope, bundle)),
        input.policy.require_holder_binding,
    ));

    checks.push(skipped(CredentialCheckName::KeyBinding, false));
    checks.push(skipped(CredentialCheckName::Schema, false));
    checks.push(skipped(CredentialCheckName::RequiredClaims, false));
    add_time_checks(
        input.envelope.valid_from,
        input.envelope.valid_until,
        input.now_unix,
        &mut checks,
    );

    checks.push(signature_check(
        Some(verify_credential_issuer_signature(
            input.envelope,
            input.issuer_verifier,
        )),
        input.policy.require_signature,
    ));
    checks.push(status_evidence_check(
        input.now_unix,
        input.policy.require_status,
        |now_unix| {
            verify_credential_status(
                input.envelope,
                input.status_list,
                now_unix,
                input.status_verifier,
            )
        },
    ));

    checks.push(skipped_or_indeterminate(
        CredentialCheckName::TrustChain,
        input.policy.require_trust_chain,
    ));
    checks.push(skipped(CredentialCheckName::TrustList, false));
    push_unevaluated_policy_checks(&mut checks);
    checks.push(skipped(CredentialCheckName::Audience, false));
    checks.push(skipped(CredentialCheckName::Nonce, false));
    checks.push(skipped(CredentialCheckName::CertificateChain, false));
    checks.push(skipped_or_indeterminate(
        CredentialCheckName::Policy,
        input.policy.require_policy,
    ));

    let decision = decision_from_checks(&checks);
    CredentialValidationResult {
        valid: decision == CredentialDecision::Allow,
        decision,
        status: derive_status_from_checks(input.envelope, input.now_unix, &checks),
        checks,
    }
}

/// Check local credential status from validity window and envelope structure.
pub fn check_credential_status_command(
    request: CredentialCheckStatusRequest,
) -> Result<CredentialStatusResult, CredentialError> {
    check_credential_envelope_status_command(request.credential, request.verification_context)
}

/// Derive local time/status state from an already decoded credential envelope.
///
/// The operation deliberately does not fetch or verify a remote status list.
/// Callers that need authoritative revocation or suspension evidence must use
/// an explicitly supplied status-list verifier.
pub fn check_credential_envelope_status_command(
    envelope: CredentialEnvelope,
    verification_context: CredentialVerificationContext,
) -> Result<CredentialStatusResult, CredentialError> {
    let mut checks = Vec::new();
    validate_credential_envelope(&envelope)?;
    add_time_checks(
        envelope.valid_from,
        envelope.valid_until,
        verification_context.now_unix,
        &mut checks,
    );
    checks.push(skipped(CredentialCheckName::Status, false));
    Ok(CredentialStatusResult {
        status: derive_local_status(&envelope, verification_context.now_unix),
        checks,
    })
}

fn requested_checks(checks: &[CredentialCheckName]) -> Vec<CredentialCheckName> {
    let mut requested = Vec::with_capacity(checks.len());
    for check in checks {
        if !requested.contains(check) {
            requested.push(*check);
        }
    }
    requested
}

fn apply_requested_checks(
    checks: &mut Vec<CredentialCheckResult>,
    requested: &[CredentialCheckName],
) {
    if requested.is_empty() {
        return;
    }

    for check in checks.iter_mut() {
        if requested.contains(&check.name) {
            // A requested check participates in authorization even when its
            // default policy treats it as informational. Otherwise an
            // evaluated failure could remain visible in the report while the
            // aggregate credential decision still authorizes the credential.
            check.mandatory = true;
            if check.outcome == CredentialCheckOutcome::Skipped {
                check.outcome = CredentialCheckOutcome::Indeterminate;
                check.severity = CredentialCheckSeverity::Warning;
            }
        }
    }
    // Requested checks narrow the reported optional checks only. Mandatory
    // checks always remain so a failed or indeterminate mandatory check can
    // never be filtered out before the decision is derived.
    checks.retain(|check| check.mandatory || requested.contains(&check.name));
}

/// Record assurance, credential-type, and algorithm policy checks as skipped.
///
/// Local validation has no caller-supplied acceptance policy for these
/// dimensions, so reporting them as passed would claim an evaluation that did
/// not happen.
fn push_unevaluated_policy_checks(checks: &mut Vec<CredentialCheckResult>) {
    checks.push(skipped(CredentialCheckName::AssuranceLevel, false));
    checks.push(skipped(CredentialCheckName::CredentialType, false));
    checks.push(skipped(CredentialCheckName::Algorithm, false));
}

fn complete_local_validation(
    envelope: &CredentialEnvelope,
    verification_context: &CredentialVerificationContext,
    policy: CredentialValidationPolicy,
    requested_checks: &[CredentialCheckName],
    mut checks: Vec<CredentialCheckResult>,
    issuer_verifier: Option<&dyn CredentialIssuerVerifier>,
) -> CredentialValidationResult {
    checks.push(skipped(CredentialCheckName::KeyBinding, false));
    checks.push(skipped(CredentialCheckName::Schema, false));
    checks.push(skipped(CredentialCheckName::RequiredClaims, false));
    add_time_checks(
        envelope.valid_from,
        envelope.valid_until,
        verification_context.now_unix,
        &mut checks,
    );
    checks.push(signature_check(
        issuer_verifier.map(|verifier| verify_credential_issuer_signature(envelope, verifier)),
        policy.require_signature,
    ));
    let [status, trust_chain, caller_policy] = local_policy_checks(policy);
    checks.push(status);
    checks.push(trust_chain);
    checks.push(skipped(CredentialCheckName::TrustList, false));
    push_unevaluated_policy_checks(&mut checks);
    checks.push(binding_expectation_check(
        CredentialCheckName::Audience,
        verification_context.audience.as_deref(),
    ));
    checks.push(binding_expectation_check(
        CredentialCheckName::Nonce,
        verification_context.nonce.as_deref(),
    ));
    checks.push(skipped(CredentialCheckName::CertificateChain, false));
    checks.push(caller_policy);
    apply_requested_checks(&mut checks, requested_checks);

    let decision = decision_from_checks(&checks);
    CredentialValidationResult {
        valid: decision == CredentialDecision::Allow,
        decision,
        status: derive_local_status(envelope, verification_context.now_unix),
        checks,
    }
}

fn local_policy_checks(policy: CredentialValidationPolicy) -> [CredentialCheckResult; 3] {
    [
        skipped_or_indeterminate(CredentialCheckName::Status, policy.require_status),
        skipped_or_indeterminate(CredentialCheckName::TrustChain, policy.require_trust_chain),
        skipped_or_indeterminate(CredentialCheckName::Policy, policy.require_policy),
    ]
}

/// Fail closed when a caller supplies a presentation binding expectation to
/// the generic credential-envelope validator. The envelope does not carry
/// authenticated nonce or audience evidence; envelope-specific verifiers must
/// perform that comparison before invoking an allow decision.
fn binding_expectation_check(
    name: CredentialCheckName,
    expected: Option<&str>,
) -> CredentialCheckResult {
    match expected {
        None => skipped(name, false),
        Some(value) if value.trim().is_empty() => {
            fail_with_code(name, CredentialCheckCode::InvalidCredential)
        }
        Some(_) => indeterminate(name, true),
    }
}

fn derive_local_status(envelope: &CredentialEnvelope, now_unix: i64) -> CredentialStatusValue {
    if now_unix >= envelope.valid_until {
        CredentialStatusValue::Expired
    } else if now_unix < envelope.valid_from {
        CredentialStatusValue::Unknown
    } else {
        // Time validity alone is not a revocation or suspension check. Keep
        // the status unknown until authenticated status evidence is supplied.
        CredentialStatusValue::Unknown
    }
}

fn status_from_error(error: &CredentialError) -> CredentialStatusValue {
    match error {
        CredentialError::Status(CredentialStatusReason::Revoked) => CredentialStatusValue::Revoked,
        CredentialError::Status(CredentialStatusReason::Suspended) => {
            CredentialStatusValue::Suspended
        }
        CredentialError::Status(CredentialStatusReason::Expired)
        | CredentialError::Validity(crate::CredentialValidityReason::Expired) => {
            CredentialStatusValue::Expired
        }
        _ => CredentialStatusValue::Unknown,
    }
}

fn pass(name: CredentialCheckName, mandatory: bool) -> CredentialCheckResult {
    CredentialCheckResult {
        name,
        outcome: CredentialCheckOutcome::Pass,
        severity: CredentialCheckSeverity::Info,
        code: CredentialCheckCode::Ok,
        mandatory,
    }
}

fn fail(name: CredentialCheckName) -> CredentialCheckResult {
    fail_with_code(name, CredentialCheckCode::InvalidCredential)
}

fn fail_with_code(name: CredentialCheckName, code: CredentialCheckCode) -> CredentialCheckResult {
    CredentialCheckResult {
        name,
        outcome: CredentialCheckOutcome::Fail,
        severity: CredentialCheckSeverity::Error,
        code,
        mandatory: true,
    }
}

fn skipped(name: CredentialCheckName, mandatory: bool) -> CredentialCheckResult {
    CredentialCheckResult {
        name,
        outcome: CredentialCheckOutcome::Skipped,
        severity: CredentialCheckSeverity::Info,
        code: CredentialCheckCode::EvidenceRequired,
        mandatory,
    }
}

fn indeterminate(name: CredentialCheckName, mandatory: bool) -> CredentialCheckResult {
    CredentialCheckResult {
        name,
        outcome: CredentialCheckOutcome::Indeterminate,
        severity: CredentialCheckSeverity::Warning,
        code: CredentialCheckCode::EvidenceRequired,
        mandatory,
    }
}

fn skipped_or_indeterminate(name: CredentialCheckName, mandatory: bool) -> CredentialCheckResult {
    if mandatory {
        indeterminate(name, true)
    } else {
        skipped(name, false)
    }
}

fn decision_from_checks(checks: &[CredentialCheckResult]) -> CredentialDecision {
    let mut has_indeterminate = false;
    let mut has_authenticated_signature = false;
    for check in checks {
        if check.name == CredentialCheckName::Signature
            && check.outcome == CredentialCheckOutcome::Pass
        {
            has_authenticated_signature = true;
        }
        if !check.mandatory {
            continue;
        }
        match check.outcome {
            CredentialCheckOutcome::Fail => return CredentialDecision::Deny,
            CredentialCheckOutcome::Indeterminate | CredentialCheckOutcome::Skipped => {
                has_indeterminate = true;
            }
            CredentialCheckOutcome::Pass | CredentialCheckOutcome::NotApplicable => {}
        }
    }

    if has_indeterminate || !has_authenticated_signature {
        CredentialDecision::Indeterminate
    } else {
        CredentialDecision::Allow
    }
}

fn derive_status_from_checks(
    envelope: &CredentialEnvelope,
    now_unix: i64,
    checks: &[CredentialCheckResult],
) -> CredentialStatusValue {
    for check in checks {
        if check.name == CredentialCheckName::Status {
            if check.outcome == CredentialCheckOutcome::Pass {
                return CredentialStatusValue::Valid;
            }
            if check.outcome != CredentialCheckOutcome::Fail {
                continue;
            }
            return match check.code {
                CredentialCheckCode::Revoked => CredentialStatusValue::Revoked,
                CredentialCheckCode::Suspended => CredentialStatusValue::Suspended,
                CredentialCheckCode::Expired => CredentialStatusValue::Expired,
                _ => CredentialStatusValue::Unknown,
            };
        }
    }
    derive_local_status(envelope, now_unix)
}

fn code_from_error(error: &CredentialError) -> CredentialCheckCode {
    match error {
        CredentialError::Signature(_) => CredentialCheckCode::InvalidSignature,
        CredentialError::Upstream(failure) => match failure.context() {
            reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_SIGNATURE_SIGNING_FAILED
            | reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_SIGNATURE_VERIFICATION_FAILED => CredentialCheckCode::InvalidSignature,
            _ => CredentialCheckCode::InvalidCredential,
        },
        CredentialError::Status(CredentialStatusReason::Revoked) => CredentialCheckCode::Revoked,
        CredentialError::Status(CredentialStatusReason::Suspended) => {
            CredentialCheckCode::Suspended
        }
        CredentialError::Status(CredentialStatusReason::Expired) => CredentialCheckCode::Expired,
        CredentialError::Status(_) => CredentialCheckCode::InvalidStatusEvidence,
        CredentialError::Validity(crate::CredentialValidityReason::NotYetValid) => {
            CredentialCheckCode::NotYetValid
        }
        CredentialError::Validity(crate::CredentialValidityReason::Expired) => {
            CredentialCheckCode::Expired
        }
        CredentialError::InvalidInput(crate::CredentialInvalidReason::InvalidValidityWindow) => {
            CredentialCheckCode::Expired
        }
        CredentialError::InvalidInput(_)
        | CredentialError::Claims(_)
        | CredentialError::Qeaa
        | CredentialError::Canonical(_)
        | CredentialError::Proto(_) => CredentialCheckCode::InvalidCredential,
    }
}

impl core::fmt::Debug for CredentialVerificationContext {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CredentialVerificationContext")
            .field("now_unix", &self.now_unix)
            .field("audience", &self.audience.as_ref().map(String::len))
            .field("nonce", &self.nonce.as_ref().map(String::len))
            .finish()
    }
}

impl Zeroize for CredentialVerificationContext {
    fn zeroize(&mut self) {
        self.now_unix.zeroize();
        self.audience.zeroize();
        self.nonce.zeroize();
    }
}

impl Drop for CredentialVerificationContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CredentialVerificationContext {}

impl core::fmt::Debug for CredentialValidateRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CredentialValidateRequest")
            .field("credential", &self.credential)
            .field("subject_bundle", &self.subject_bundle.is_some())
            .field("verification_context", &self.verification_context)
            .field("policy", &self.policy)
            .field("checks", &self.checks)
            .finish()
    }
}

impl core::fmt::Debug for CredentialCheckStatusRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CredentialCheckStatusRequest")
            .field("credential", &self.credential)
            .field("verification_context", &self.verification_context)
            .finish()
    }
}

#[cfg(test)]
#[path = "binding_expectation_tests.rs"]
mod binding_expectation_tests;
