// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_core::validate::limits::MAX_KEY_HISTORY_ENTRIES;
use reallyme_did_core::validate::validate_did_document as core_validate_did_document;
use reallyme_did_core::validate::validate_did_document_consistency as core_validate_did_document_consistency;
use reallyme_did_core::validate::validate_did_document_transition as core_validate_did_document_transition;
use reallyme_did_core::validate::validate_observed_did_document_successors as core_validate_observed_successors;
use reallyme_did_method_me::{parse_did_me, verify_genesis_core_identifier};
use reallyme_did_types::DIDDocument;

/// Caller-supplied DNS and well-known responses for offline domain verification.
pub use reallyme_did_core::validate::DomainResponse;
/// Environment containing optional DNS and HTTPS resolver callbacks.
pub use reallyme_did_core::validate::DomainVerificationEnv;
/// Full DID validation result returned by the core validator.
pub use reallyme_did_core::validate::FullValidationResult;
/// Stable DID validation reason codes.
pub use reallyme_did_core::validate::{
    DidValidationCode, DidValidationIssue, DidValidationLocation,
};

include!("generated/validate_boundary_api.rs");

include!("generated/validate_models_api.rs");

include!("generated/validate_operations_api.rs");

fn validate_did_impl(doc: &DIDDocument, env: DomainVerificationEnv) -> FullValidationResult {
    let mut result = core_validate_did_document(doc, env);
    apply_identifier_binding(doc, &mut result);
    result
}

fn validate_did_transition_impl(
    previous: &DIDDocument,
    next: &DIDDocument,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    let mut result = core_validate_did_document_transition(previous, next, env);
    apply_identifier_binding(next, &mut result);
    result
}

fn validate_observed_did_successors_impl(
    previous: &DIDDocument,
    successors: &[DIDDocument],
    env: DomainVerificationEnv,
) -> FullValidationResult {
    let mut result = core_validate_observed_successors(previous, successors, env);
    let validated_successor = successors.iter().find(|successor| {
        core_validate_did_document_transition(
            previous,
            successor,
            DomainVerificationEnv {
                resolve_txt: None,
                fetch_url: None,
            },
        )
        .ok
    });
    if let Some(successor) = validated_successor {
        apply_identifier_binding(successor, &mut result);
    }
    result
}

fn validate_did_chain_from_trusted_head_impl(
    chain: &[DIDDocument],
    trusted_head: DidTrustedHead<'_>,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    let Some((first, successors)) = chain.split_first() else {
        return failed_result(
            DidValidationCode::TransitionInvalid,
            DidValidationLocation::Core,
        );
    };
    if first.current_core != trusted_head.current_core || first.sequence != trusted_head.sequence {
        return failed_result(
            DidValidationCode::TransitionInvalid,
            DidValidationLocation::Core,
        );
    }
    if successors.is_empty() {
        return core_validate_did_document_consistency(first, env);
    }
    let Some((head, middle)) = successors.split_last() else {
        return failed_result(
            DidValidationCode::TransitionInvalid,
            DidValidationLocation::Core,
        );
    };
    validate_did_with_successors_from_trusted_head(first, middle, head, env)
}

fn validate_did_with_successors_from_trusted_head_impl(
    trusted_document: &DIDDocument,
    intervening_successors: &[DIDDocument],
    head: &DIDDocument,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    let mut previous = trusted_document;
    for document in intervening_successors {
        let result = validate_did_transition(previous, document, no_domain_env());
        if !result.ok {
            return result;
        }
        previous = document;
    }
    validate_did_transition(previous, head, env)
}

fn validate_did_chain_impl(
    chain: &[DIDDocument],
    env: DomainVerificationEnv,
) -> FullValidationResult {
    match chain.split_last() {
        Some((head, history)) => validate_did_with_history(history, head, env),
        None => failed_result(
            DidValidationCode::TransitionInvalid,
            DidValidationLocation::Core,
        ),
    }
}

fn validate_did_with_history_impl(
    history: &[DIDDocument],
    head: &DIDDocument,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    if history.len() >= MAX_DID_CHAIN_DOCUMENTS {
        return failed_result(
            DidValidationCode::ResourceLimitExceeded,
            DidValidationLocation::KeyHistory,
        );
    }

    let mut previous: Option<&DIDDocument> = None;
    for doc in history {
        let result = match previous {
            None => validate_did(doc, no_domain_env()),
            Some(previous_doc) => validate_did_transition(previous_doc, doc, no_domain_env()),
        };
        if !result.ok {
            return result;
        }
        previous = Some(doc);
    }

    match previous {
        None => validate_did(head, env),
        Some(previous_doc) => validate_did_transition(previous_doc, head, env),
    }
}

fn no_domain_env() -> DomainVerificationEnv<'static> {
    DomainVerificationEnv {
        resolve_txt: None,
        fetch_url: None,
    }
}

fn validate_did_consistency_impl(
    doc: &DIDDocument,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    let mut result = core_validate_did_document_consistency(doc, env);
    apply_identifier_binding(doc, &mut result);
    result
}

fn apply_identifier_binding(doc: &DIDDocument, result: &mut FullValidationResult) {
    if parse_did_me(&doc.id).is_err() {
        result.errors.push(DidValidationIssue::new(
            DidValidationCode::IdentifierInvalid,
            DidValidationLocation::Id,
        ));
        result.ok = false;
    }

    if result.ok && doc.sequence == 1 {
        let bound = result
            .core
            .as_ref()
            .is_some_and(|core| verify_genesis_core_identifier(&doc.id, core).is_ok());
        if !bound {
            result.errors.push(DidValidationIssue::new(
                DidValidationCode::IdentifierInvalid,
                DidValidationLocation::Id,
            ));
            result.ok = false;
        }
    }
}

fn failed_result(code: DidValidationCode, location: DidValidationLocation) -> FullValidationResult {
    FullValidationResult {
        ok: false,
        errors: vec![DidValidationIssue::new(code, location)],
        warnings: Vec::new(),
        core: None,
    }
}

fn validate_did_with_domain_evidence_impl(
    doc: &DIDDocument,
    evidence: &DomainResponse,
) -> FullValidationResult {
    let resolve_txt = |domain: &str| {
        evidence
            .dns_txt
            .get(domain)
            .cloned()
            .ok_or(reallyme_did_core::validate::DomainVerificationError::MissingDnsResponse)
    };
    let fetch_url =
        |url: &str| {
            evidence.wellknown.get(url).cloned().ok_or(
                reallyme_did_core::validate::DomainVerificationError::MissingWellKnownResponse,
            )
        };

    validate_did(
        doc,
        DomainVerificationEnv {
            resolve_txt: Some(&resolve_txt),
            fetch_url: Some(&fetch_url),
        },
    )
}
