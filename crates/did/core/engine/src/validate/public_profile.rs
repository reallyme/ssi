// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::{alg_str_to_alg, Algorithm};
use reallyme_did_types::{Attestation, DIDDocument, VerificationMethod};

use super::authority::CoreAuthority;
use super::update_policy::is_terminal_deactivation_shape;
use super::{DidValidationCode, DidValidationIssue, DidValidationLocation};

fn category_five(algorithm: Algorithm) -> bool {
    matches!(algorithm, Algorithm::MlDsa87 | Algorithm::SlhDsaSha2_256s)
}

fn root_algorithm(algorithm: Algorithm) -> bool {
    category_five(algorithm) || matches!(algorithm, Algorithm::Ed25519 | Algorithm::SlhDsaSha2_128s)
}

fn method_algorithm(methods: &[VerificationMethod], reference: &str) -> Option<Algorithm> {
    let method = methods.iter().find(|method| method.id == reference)?;
    if method.vm_type != "Multikey" {
        return None;
    }
    alg_str_to_alg(method.algorithm.as_deref()?).ok()
}

/// Called after signature and threshold verification against canonical core authority.
pub(super) fn has_category_five_attestation(
    authority: &CoreAuthority,
    attestations: &[Attestation],
) -> bool {
    authority
        .update_policy
        .allowed_verification_methods
        .iter()
        .all(|reference| {
            method_algorithm(&authority.verification_methods, reference).is_some_and(root_algorithm)
        })
        && attestations.iter().any(|attestation| {
            authority
                .update_policy
                .allowed_verification_methods
                .contains(&attestation.vm)
                && method_algorithm(&authority.verification_methods, &attestation.vm)
                    .is_some_and(category_five)
        })
}

pub(super) fn check_roles(doc: &DIDDocument, errors: &mut Vec<DidValidationIssue>) {
    if is_terminal_deactivation_shape(doc) {
        return;
    }
    let algorithm = |reference: &str| method_algorithm(&doc.verification_method, reference);
    let has_category_five = |references: &[String]| {
        references
            .iter()
            .any(|reference| algorithm(reference).is_some_and(category_five))
    };
    let authentication_valid = doc.authentication.iter().all(|reference| {
        algorithm(reference).is_some_and(|key| {
            category_five(key) || matches!(key, Algorithm::Ed25519 | Algorithm::P256)
        })
    }) && doc.authentication.iter().any(|reference| {
        reference == "#ed25519" && algorithm(reference) == Some(Algorithm::Ed25519)
    }) && has_category_five(&doc.authentication);
    let assertion_valid = doc.assertion_method.iter().all(|reference| {
        algorithm(reference).is_some_and(|key| root_algorithm(key) || key == Algorithm::P256)
    }) && doc.assertion_method.iter().any(|reference| {
        algorithm(reference).is_some_and(|key| category_five(key) || key == Algorithm::P256)
    });
    let agreement_valid = doc
        .key_agreement
        .iter()
        .any(|reference| algorithm(reference) == Some(Algorithm::X25519))
        && doc.key_agreement.iter().any(|reference| {
            matches!(
                algorithm(reference),
                Some(Algorithm::MlKem768 | Algorithm::MlKem1024)
            )
        });
    if !(authentication_valid && assertion_valid && agreement_valid) {
        errors.push(DidValidationIssue::new(
            DidValidationCode::VerificationMethodInvalid,
            DidValidationLocation::Relationship,
        ));
    }
    if !has_category_five(&doc.capability_invocation)
        || !doc
            .capability_invocation
            .iter()
            .all(|reference| algorithm(reference).is_some_and(root_algorithm))
    {
        errors.push(DidValidationIssue::new(
            DidValidationCode::UpdatePolicyInvalid,
            DidValidationLocation::UpdatePolicy,
        ));
    }
}
