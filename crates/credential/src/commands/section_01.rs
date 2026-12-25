// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    validate_credential_envelope, validate_credential_with_bundle,
    verify_credential_issuer_signature, verify_credential_status, CredentialEnvelope,
    CredentialError, CredentialIssuerVerifier, CredentialStatusListVerifier,
    CredentialStatusReason,
};
use reallyme_credential_claims::SubjectPrivateBundle;
use reallyme_credential_status::StatusList;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/section_01_models_api.rs");

include!("generated/section_01_domain_api.rs");

include!("generated/section_01_result_api.rs");

include!("generated/section_01_api.rs");

impl Default for CredentialValidationPolicy {
    fn default() -> Self {
        Self {
            require_signature: true,
            require_status: true,
            require_holder_binding: false,
            require_trust_chain: false,
            require_policy: false,
        }
    }
}

include!("generated/section_01_operations_api.rs");

fn validate_credential_command_impl(
    request: CredentialValidateRequest,
) -> CredentialValidationResult {
    let mut checks = Vec::new();
    let envelope = &request.credential;
    match validate_credential_envelope(envelope) {
        Ok(()) => {
            checks.push(pass(CredentialCheckName::Structure, true));
            checks.push(pass(CredentialCheckName::Format, true));
            checks.push(pass(CredentialCheckName::Issuer, true));
            checks.push(pass(CredentialCheckName::SubjectBinding, true));
            checks.push(pass(CredentialCheckName::Claims, true));
        }
        Err(error) => {
            checks.push(fail(CredentialCheckName::Structure));
            return CredentialValidationResult {
                valid: false,
                decision: CredentialDecision::Deny,
                checks,
                status: status_from_error(&error),
            };
        }
    }

    checks.push(holder_binding_check(
        request
            .subject_bundle
            .as_ref()
            .map(|bundle| validate_credential_with_bundle(envelope, bundle)),
        request.policy.require_holder_binding,
    ));

    complete_local_validation(
        envelope,
        &request.verification_context,
        request.policy,
        &request.checks,
        checks,
        None,
    )
}

include!("generated/section_01_methods_api.rs");

fn validate_credential_envelope_command_impl(
    envelope: CredentialEnvelope,
    subject_bundle: Option<&SubjectPrivateBundle>,
    issuer_verifier: Option<&dyn CredentialIssuerVerifier>,
    verification_context: CredentialVerificationContext,
    policy: CredentialValidationPolicy,
    selected_checks: Vec<CredentialCheckName>,
) -> CredentialValidationResult {
    let mut checks = Vec::new();
    if let Err(error) = validate_credential_envelope(&envelope) {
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

    checks.push(pass(CredentialCheckName::Structure, true));
    checks.push(pass(CredentialCheckName::Format, true));
    checks.push(pass(CredentialCheckName::Issuer, true));
    checks.push(pass(CredentialCheckName::SubjectBinding, true));
    checks.push(pass(CredentialCheckName::Claims, true));
    checks.push(holder_binding_check(
        subject_bundle.map(|bundle| validate_credential_with_bundle(&envelope, bundle)),
        policy.require_holder_binding,
    ));

    complete_local_validation(
        &envelope,
        &verification_context,
        policy,
        &selected_checks,
        checks,
        issuer_verifier,
    )
}
