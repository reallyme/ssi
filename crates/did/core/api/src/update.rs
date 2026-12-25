// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::DidApiError;
use crate::validate::{
    validate_did_consistency, validate_did_transition, DomainVerificationEnv, FullValidationResult,
};
use reallyme_keys::KeySet;

use reallyme_did_core::update::{
    update_engine, UpdateError, UpdateMetadata, UpdateOptions, UpdateRelationships,
};

use reallyme_did_types::{DIDDocument, DomainVerification, Service};

include!("generated/update_result_api.rs");

include!("generated/update_operations_api.rs");

fn build_update_options_impl(
    old_doc: &DIDDocument,
    cfg: UpdateConfig,
) -> Result<UpdateOptions<'_>, DidApiError> {
    let policy = old_doc
        .update_policy
        .as_ref()
        .ok_or(DidApiError::MissingUpdatePolicy)?;

    let allowed = match (cfg.allowed, cfg.invocation) {
        (Some(allowed), Some(invocation)) if allowed == invocation => allowed,
        (Some(_), Some(_)) => return Err(DidApiError::RelationshipAssignmentInvalid),
        (Some(allowed), None) => allowed,
        (None, Some(invocation)) => invocation,
        (None, None) => policy.allowed_verification_methods.clone(),
    };
    let threshold = cfg.threshold.or(policy.threshold);

    let rotate = cfg
        .rotate_vms
        .unwrap_or_default()
        .into_iter()
        .map(|id| (id, true))
        .collect();

    Ok(UpdateOptions {
        old: old_doc,
        rotate,
        allowed,
        threshold,
        deactivate: cfg.deactivate,
        services: cfg.services,
        domain_verification: cfg.domain_verification,
        relationships: UpdateRelationships {
            authentication: cfg.authentication,
            assertion: cfg.assertion,
            key_agreement: cfg.key_agreement,
        },
        metadata: UpdateMetadata {
            also_known_as: cfg.also_known_as,
            hardware_bound: cfg.hardware_bound,
            biometric_protected: cfg.biometric_protected,
            user_verification_method: cfg.user_verification_method,
            device_model: cfg.device_model,
        },
        created: cfg.created,
    })
}

fn update_did_impl(
    old_doc: &DIDDocument,
    ks: &KeySet,
    cfg: UpdateConfig,
) -> Result<(DIDDocument, KeySet), DidApiError> {
    update_did_with_keysets(old_doc, ks, ks, cfg, &[])
}

/// Update with distinct authorization and post-update key material.
///
/// `authorization_ks` holds the private keys active in `old_doc`: a did:me
/// transition is authorized by the previous core's controller keys, so key
/// rotation must never sign the new core with the replacement keys.
/// `current_ks` holds the key material of the resulting document (rotated
/// public keys and keys for regenerated Data Integrity proofs) and is returned.
pub(crate) fn update_did_with_keysets(
    old_doc: &DIDDocument,
    authorization_ks: &KeySet,
    current_ks: &KeySet,
    cfg: UpdateConfig,
    excluded_authorization_methods: &[String],
) -> Result<(DIDDocument, KeySet), DidApiError> {
    if old_doc.id.is_empty() {
        return Err(DidApiError::MissingOldDocumentId);
    }
    if !validate_did_consistency(
        old_doc,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    )
    .ok
    {
        return Err(DidApiError::UpdateRejected);
    }

    // Clone KeySet (never mutate caller state)
    let mut new_ks = KeySet::new();
    current_ks.copy_into(&mut new_ks);

    // Normalize config → engine options
    let opts = build_update_options(old_doc, cfg)?;

    // Delegate to core update engine
    let doc = update_engine(
        opts,
        |id| {
            if is_excluded_verification_method(&old_doc.id, id, excluded_authorization_methods) {
                return None;
            }

            authorization_ks
                .get_private(id)
                .ok()
                .and_then(|key| (!key.is_empty()).then_some(key.to_vec()))
        },
        |id| {
            new_ks
                .get_private(id)
                .ok()
                .and_then(|key| (!key.is_empty()).then_some(key.to_vec()))
        },
        |id| {
            new_ks
                .get_public(id)
                .ok()
                .and_then(|public_key| (!public_key.is_empty()).then_some(public_key))
        },
    )
    .map_err(map_update_error)?;

    if !validate_did_transition(
        old_doc,
        &doc,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    )
    .ok
    {
        return Err(DidApiError::UpdateRejected);
    }

    Ok((doc, new_ks))
}

fn is_excluded_verification_method(did: &str, id: &str, excluded: &[String]) -> bool {
    excluded
        .iter()
        .any(|candidate| verification_method_refs_match(did, id, candidate))
}

fn verification_method_refs_match(did: &str, left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }

    if let Some(left_fragment) = left.strip_prefix(did) {
        return left_fragment == right;
    }

    if let Some(right_fragment) = right.strip_prefix(did) {
        return left == right_fragment;
    }

    false
}

fn map_update_error(error: UpdateError) -> DidApiError {
    match error {
        UpdateError::PolicyViolation => DidApiError::PolicyViolation,
        _ => DidApiError::UpdateRejected,
    }
}

fn deactivate_did_impl(
    old_doc: &DIDDocument,
    ks: &KeySet,
) -> Result<(DIDDocument, KeySet), DidApiError> {
    update_did(
        old_doc,
        ks,
        UpdateConfig {
            services: None,
            also_known_as: None,
            hardware_bound: None,
            biometric_protected: None,
            user_verification_method: None,
            device_model: None,
            allowed: None,
            threshold: None,
            deactivate: true,
            domain_verification: None,
            rotate_vms: None,
            authentication: None,
            assertion: None,
            invocation: None,
            key_agreement: None,
            created: None,
        },
    )
}

fn deactivate_did_validated_impl(
    old_doc: &DIDDocument,
    ks: &KeySet,
) -> Result<DeactivationResult, DidApiError> {
    let (document, keyset) = deactivate_did(old_doc, ks)?;
    let validation = validate_did_transition(
        old_doc,
        &document,
        DomainVerificationEnv {
            resolve_txt: None,
            fetch_url: None,
        },
    );

    if !validation.ok {
        return Err(DidApiError::UpdateRejected);
    }

    Ok(DeactivationResult {
        document,
        keyset,
        validation,
    })
}

fn set_key_relationships_impl(
    old_doc: &DIDDocument,
    ks: &KeySet,
    cfg: RelationshipAssignmentConfig,
) -> Result<(DIDDocument, KeySet), DidApiError> {
    update_did(
        old_doc,
        ks,
        UpdateConfig {
            services: None,
            also_known_as: None,
            hardware_bound: None,
            biometric_protected: None,
            user_verification_method: None,
            device_model: None,
            allowed: cfg.invocation.clone(),
            threshold: cfg.threshold,
            deactivate: false,
            domain_verification: None,
            rotate_vms: None,
            authentication: cfg.authentication,
            assertion: cfg.assertion,
            invocation: cfg.invocation,
            key_agreement: cfg.key_agreement,
            created: cfg.created,
        },
    )
}
