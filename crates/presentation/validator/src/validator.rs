// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Core, protocol-agnostic VP validation logic (policy/semantic).
//!
//! This module evaluates a Presentation against a selected policy using
//! cryptographic facts, status information, QEAA context, and a caller-supplied
//! binding result.
//!
//! It does **not** perform cryptographic verification of issuer/holder proofs.
//! It also does **not** depend on any delivery or transport protocol (OpenID4VP,
//! Web, mdoc, etc.).

use reallyme_vp_policy::{
    evaluate, evaluate_with_verified_credential, selector::policy_for_claimset, EvaluationContext,
    PolicyDecision, StatusContext,
};

use identity_core_primitives::Algorithm;
use identity_credential_claims_core::ClaimsRegistry;
use identity_presentation_vp_core::model::Presentation;
use reallyme_credential_audit::{
    screen_qeaa_metadata_with_policy, IdentityProofingLevel, QeaaCompliance, QeaaMetadataPolicy,
    DEFAULT_MAX_STATUS_AGE_SECONDS,
};

use crate::{error::VpValidationError, oidc_error::map_policy_decision};

include!("generated/validator_models_api.rs");

include!("generated/validator_result_api.rs");

include!("generated/validator_operations_api.rs");

fn evaluate_presentation_policy_impl<'a>(
    input: VpValidationInput<'a>,
) -> Result<PolicyDecision, VpValidationError> {
    evaluate_presentation_policy_internal(input, None)
}

fn evaluate_presentation_policy_with_verified_credential_impl<'a>(
    input: VpValidationInput<'a>,
    credential: &'a reallyme_credential::CredentialEnvelope,
) -> Result<PolicyDecision, VpValidationError> {
    evaluate_presentation_policy_internal(input, Some(credential))
}

fn evaluate_presentation_policy_internal<'a>(
    input: VpValidationInput<'a>,
    verified_credential: Option<&'a reallyme_credential::CredentialEnvelope>,
) -> Result<PolicyDecision, VpValidationError> {
    // ---------------------------------------------------------------------
    // 1) Select policy for the requested claimset
    // ---------------------------------------------------------------------

    let policy =
        policy_for_claimset(input.claimset_id).ok_or(VpValidationError::UnsupportedClaimset)?;

    // Presence in `qeaa_audit_ok` means the evidence passed cryptographic and
    // freshness validation. Profile-specific LOIP thresholds are evaluated by
    // the presentation policy below, including mandatory-evidence handling.

    let qeaa_audit_policy = QeaaMetadataPolicy {
        now_unix: input.now_unix,
        min_identity_proofing_level: IdentityProofingLevel::Unspecified,
        max_status_age_seconds: DEFAULT_MAX_STATUS_AGE_SECONDS,
        require_current_audit_period: true,
    };

    let qeaa_audit_ok = match input.qeaa.qeaa_from_vc {
        Some(q) => {
            // QEAA provided: audit evidence must pass. Presentation policy
            // still owns whether the evidence level is sufficient for the
            // selected claimset/profile.
            screen_qeaa_metadata_with_policy(q, qeaa_audit_policy)
                .ok()
                .map(|_| q)
        }

        None => {
            // QEAA missing: always treated as audit failure
            None
        }
    };

    // ---------------------------------------------------------------------
    // 3) Build policy evaluation context
    //
    // This context is format- and protocol-agnostic.
    // ---------------------------------------------------------------------

    let ctx = EvaluationContext {
        // Binding result comes from the caller (OID4VP, Web, etc.)
        binding_ok: input.binding_ok,

        now_unix: input.now_unix,
        presentation: input.presentation,

        // Cryptographic facts
        issuer_algorithm: input.crypto.issuer_algorithm,
        holder_algorithm: input.crypto.holder_algorithm,

        // Claims & policy selection
        claims_registry: input.claims_registry,
        claimset_id: input.claimset_id,

        // Status checking delegated to policy
        status: input.status,

        // QEAA inputs
        qeaa: input.qeaa.qeaa_from_vc,
        qeaa_audit_ok,
    };

    // ---------------------------------------------------------------------
    // 4) Evaluate policy
    // ---------------------------------------------------------------------

    let decision = match verified_credential {
        Some(credential) => evaluate_with_verified_credential(&policy, &ctx, credential),
        None => evaluate(&policy, &ctx),
    };

    // ---------------------------------------------------------------------
    // 5) Canonical mapping from policy decision to validator error
    //
    // This ensures consistent semantics across all delivery mechanisms.
    // ---------------------------------------------------------------------

    map_policy_decision(decision.clone())?;

    // ---------------------------------------------------------------------
    // 6) Return decision for protocol / UX layers
    // ---------------------------------------------------------------------

    Ok(decision)
}
