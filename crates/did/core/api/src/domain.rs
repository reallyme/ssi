// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_core::validate::{
    validate_domain_entry, validate_domain_response, DidDocumentViewForDV, DomainResponse,
    DomainVerificationEnv, DomainVerificationError,
};
use reallyme_did_core::validate::{DidValidationCode, DidValidationIssue, DidValidationLocation};
use reallyme_did_types::{DIDDocument, DomainVerification};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/domain_models_api.rs");

impl From<SingleDomainValidationError> for IdentityCoreErrorReason {
    fn from(error: SingleDomainValidationError) -> Self {
        match error {
            SingleDomainValidationError::VerificationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOMAIN
            }
            SingleDomainValidationError::Verification(error) => error.into(),
        }
    }
}

include!("generated/domain_result_api.rs");

include!("generated/domain_operations_api.rs");

fn validate_single_domain_binding_impl(
    did: &str,
    dv: &DomainVerification,
    env: &DomainVerificationEnv<'_>,
) -> SingleDomainValidationResult {
    let view = DidDocumentViewForDV { id: did };

    match validate_domain_entry(dv, &view, env) {
        Ok(true) => SingleDomainValidationResult {
            ok: true,
            error: None,
        },

        Ok(false) => SingleDomainValidationResult {
            ok: false,
            error: Some(SingleDomainValidationError::VerificationFailed),
        },

        Err(e) => SingleDomainValidationResult {
            ok: false,
            error: Some(SingleDomainValidationError::Verification(e)),
        },
    }
}

include!("generated/domain_providers_api.rs");

fn validate_domain_bindings_impl(
    doc: &DIDDocument,
    env: &DomainVerificationEnv<'_>,
) -> (bool, Vec<DidValidationIssue>) {
    let mut errors = Vec::new();

    // Same semantics as TS / Go:
    // no domainVerification = nothing to verify
    if doc.domain_verification.is_empty() {
        return (true, errors);
    }

    for dv in &doc.domain_verification {
        let res = validate_single_domain_binding(&doc.id, dv, env);
        if !res.ok && res.error.is_some() {
            errors.push(domain_issue(DidValidationCode::DomainVerificationFailed));
        }
    }

    (errors.is_empty(), errors)
}

fn validate_did_domain_impl(
    doc: &DIDDocument,
    env: &DomainVerificationEnv<'_>,
) -> (bool, Vec<DidValidationIssue>) {
    validate_domain_bindings(doc, env)
}

fn validate_did_with_domain_verification_impl(
    doc: &DIDDocument,
    response: &DomainResponse,
) -> (bool, Vec<DidValidationIssue>) {
    validate_domain_response(doc, response)
}

fn domain_issue(code: DidValidationCode) -> DidValidationIssue {
    DidValidationIssue::new(code, DidValidationLocation::DomainVerification)
}

#[cfg(test)]
#[path = "domain_proto_error_tests.rs"]
mod proto_error_tests;
