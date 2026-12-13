// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! did:me update transition validation.
//!
//! A non-genesis core is authorized by the controller keys and update policy of
//! the directly preceding core, not by its own contents. This module binds the
//! next document to the previous canonical core by CID and verifies the next
//! document's attestations with the previous core's committed authority.

use crate::core::CoreFormat;
use crate::update::UpdateError;
use reallyme_did_types::DIDDocument;
use zeroize::Zeroize;

use crate::validate::authority::decode_core_authority;
use crate::validate::core::validate_core_snapshot_for_format;
use crate::validate::did_document::{validate_with_authority, AttestationAuthority};
use crate::validate::{
    DidMeDocCoreView, DidValidationCode, DidValidationIssue, DidValidationLocation,
    DomainVerificationEnv, FullValidationResult,
};

/// Validate `next` as the direct successor of `previous`.
///
/// The previous document supplies the update authority: `next.attestations`
/// must be valid signatures over `next`'s canonical core by controller keys
/// committed in `previous`'s canonical core, satisfying `previous`'s committed
/// update policy. The previous core is bound by CID: `previous.coreCbor` must
/// hash to `previous.currentCore`, which must equal `next.prev`.
///
/// This function authenticates a single step. The caller remains responsible
/// for having established trust in `previous`, either as a validated genesis
/// document or as the head of a previously validated transition chain.
pub fn validate_did_document_transition(
    previous: &DIDDocument,
    next: &DIDDocument,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    validate_transition(previous, next, env, CoreFormat::ProjectionBound)
}

/// Authenticate a public did:me v1 update using the previously trusted core.
pub fn validate_public_did_document_transition(
    previous: &DIDDocument,
    next: &DIDDocument,
    env: DomainVerificationEnv,
) -> FullValidationResult {
    validate_transition(previous, next, env, CoreFormat::PublicV1)
}

pub(crate) fn validate_transition(
    previous: &DIDDocument,
    next: &DIDDocument,
    env: DomainVerificationEnv,
    format: CoreFormat,
) -> FullValidationResult {
    let previous_core = validate_previous_core(previous, format);

    let previous_core_value = match (previous_core.ok, previous_core.core.as_ref()) {
        (true, Some(value)) => value,
        _ => return transition_invalid_result(),
    };

    if validate_transition_links(previous, next).is_err() {
        return transition_invalid_result();
    }

    // A deactivated (terminal) previous state has no update authority left.
    match decode_core_authority(&previous.id, previous_core_value) {
        Some(authority)
            if !authority
                .update_policy
                .allowed_verification_methods
                .is_empty() => {}
        _ => return transition_invalid_result(),
    }

    validate_with_authority(
        next,
        env,
        AttestationAuthority::Previous(previous_core_value),
        format,
    )
}

/// Validate an observed successor set and reject authenticated forks.
///
/// A compromised key can produce two individually valid successors. Callers
/// that have observed more than one candidate must evaluate the set together;
/// accepting whichever response arrived first would make rollback and
/// equivocation invisible to the validation layer.
pub fn validate_observed_did_document_successors(
    previous: &DIDDocument,
    successors: &[DIDDocument],
    env: DomainVerificationEnv,
) -> FullValidationResult {
    if successors.is_empty() {
        return transition_invalid_result();
    }
    let mut valid_successor: Option<&DIDDocument> = None;
    for successor in successors {
        let result = validate_did_document_transition(
            previous,
            successor,
            DomainVerificationEnv {
                resolve_txt: None,
                fetch_url: None,
            },
        );
        if result.ok {
            if valid_successor
                .is_some_and(|existing| existing.current_core != successor.current_core)
            {
                return FullValidationResult {
                    ok: false,
                    errors: vec![DidValidationIssue::new(
                        DidValidationCode::TransitionEquivocation,
                        DidValidationLocation::Core,
                    )],
                    warnings: Vec::new(),
                    core: None,
                };
            }
            valid_successor = Some(successor);
        }
    }
    match valid_successor {
        Some(successor) => validate_did_document_transition(previous, successor, env),
        None => transition_invalid_result(),
    }
}

pub(crate) fn validate_transition_links(
    previous: &DIDDocument,
    next: &DIDDocument,
) -> Result<(), UpdateError> {
    if next.id != previous.id {
        return Err(UpdateError::InvalidState);
    }
    if previous.sequence.checked_add(1) != Some(next.sequence) {
        return Err(UpdateError::InvalidSequence);
    }
    if next.prev.as_deref() != Some(previous.current_core.as_str()) {
        return Err(UpdateError::InvalidPrev);
    }

    // keyHistory must extend the previous history by exactly the previous CID.
    let Some((last, prefix)) = next.key_history.split_last() else {
        return Err(UpdateError::InvalidPrev);
    };
    if last != &previous.current_core || prefix != previous.key_history.as_slice() {
        return Err(UpdateError::InvalidPrev);
    }
    Ok(())
}

pub(crate) fn validate_previous_core(
    previous: &DIDDocument,
    format: CoreFormat,
) -> FullValidationResult {
    let mut result = validate_core_snapshot_for_format(
        DidMeDocCoreView {
            id: &previous.id,
            controller: &previous.controller,
            sequence: previous.sequence,
            prev: previous.prev.as_deref(),
            current_core: &previous.current_core,
            core_cbor: &previous.core_cbor,
        },
        format,
    );
    result.cbor_bytes.zeroize();
    FullValidationResult {
        ok: result.ok,
        errors: result.errors,
        warnings: result.warnings,
        core: result.core,
    }
}

fn transition_invalid_result() -> FullValidationResult {
    FullValidationResult {
        ok: false,
        errors: vec![DidValidationIssue::new(
            DidValidationCode::TransitionInvalid,
            DidValidationLocation::Core,
        )],
        warnings: Vec::new(),
        core: None,
    }
}
