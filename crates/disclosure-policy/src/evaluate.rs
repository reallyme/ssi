// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::Algorithm;
use reallyme_vp_core::{DisclosureMode, Presentation};

use crate::error::{PolicyDecision, VpPolicyError};
use crate::model::{PredicateOperand, VpPolicy};

include!("generated/evaluate_symbols_api.rs");

include!("generated/evaluate_models_api.rs");

include!("generated/evaluate_operations_api.rs");

fn evaluate_impl(policy: &VpPolicy, ctx: &EvaluationContext<'_>) -> PolicyDecision {
    let mut errors = Vec::new();

    validate_policy_configuration(policy, &mut errors);

    if !ctx.binding_ok {
        errors.push(VpPolicyError::InvalidBinding);
    }
    if let Presentation::Zk(presentation) = ctx.presentation {
        if ctx.now_unix >= presentation.freshness().expiry_unix {
            errors.push(VpPolicyError::Expired);
        }
    }

    validate_format(policy, ctx.presentation, &mut errors);
    validate_algorithms(policy, ctx, &mut errors);
    validate_claimset(policy, ctx.claimset_id, &mut errors);
    validate_required_claims(policy, ctx.disclosures, &mut errors);
    validate_status(policy, ctx.status, &mut errors);
    validate_qeaa(policy, ctx.qeaa.as_ref(), &mut errors);

    if errors.is_empty() {
        PolicyDecision::Accept
    } else {
        PolicyDecision::Reject(errors)
    }
}

fn validate_format(
    policy: &VpPolicy,
    presentation: &Presentation,
    errors: &mut Vec<VpPolicyError>,
) {
    match presentation {
        Presentation::SdJwtVc(_) if !policy.allow_sd_jwt => {
            errors.push(VpPolicyError::PresentationFormatNotAllowed);
        }
        Presentation::Zk(_) if !policy.allow_zk => {
            errors.push(VpPolicyError::PresentationFormatNotAllowed);
        }
        Presentation::Mdoc(_) if !policy.allow_mdoc => {
            errors.push(VpPolicyError::PresentationFormatNotAllowed);
        }
        _ => {}
    }
}

fn validate_algorithms(
    policy: &VpPolicy,
    ctx: &EvaluationContext<'_>,
    errors: &mut Vec<VpPolicyError>,
) {
    if !policy
        .allowed_issuer_algorithms
        .contains(&ctx.issuer_algorithm)
    {
        errors.push(VpPolicyError::AlgorithmNotAllowed);
    }

    if !policy
        .allowed_holder_algorithms
        .contains(&ctx.holder_algorithm)
    {
        errors.push(VpPolicyError::AlgorithmNotAllowed);
    }
}

fn validate_claimset(policy: &VpPolicy, claimset_id: &str, errors: &mut Vec<VpPolicyError>) {
    if let Some(allowed) = &policy.allowed_claimsets {
        if !allowed.iter().any(|candidate| candidate == claimset_id) {
            errors.push(VpPolicyError::ClaimsetNotAllowed);
        }
    }
}

fn validate_required_claims(
    policy: &VpPolicy,
    disclosures: &[ExtractedDisclosure],
    errors: &mut Vec<VpPolicyError>,
) {
    if policy.required_claims.len() > MAX_EVALUATED_REQUIRED_CLAIMS {
        errors.push(VpPolicyError::RequiredClaimInvalid);
        return;
    }
    if disclosures.len() > MAX_EVALUATED_DISCLOSURES {
        errors.push(VpPolicyError::ProofInvalid);
        return;
    }
    let mut seen_disclosures = std::collections::BTreeSet::new();
    if disclosures
        .iter()
        .any(|claim| !seen_disclosures.insert(claim.claim_path.as_str()))
    {
        errors.push(VpPolicyError::ProofInvalid);
    }
    for required in &policy.required_claims {
        let Some(disclosed) = disclosures
            .iter()
            .find(|claim| claim.claim_path == required.claim_path)
        else {
            errors.push(VpPolicyError::MissingClaim);
            continue;
        };

        if disclosed.mode != required.mode || disclosed.operand != required.operand {
            errors.push(VpPolicyError::PredicateNotSatisfied);
        }
    }
    if !policy.required_claims.is_empty() {
        for disclosed in disclosures {
            if !policy
                .required_claims
                .iter()
                .any(|required| required.claim_path == disclosed.claim_path)
            {
                errors.push(VpPolicyError::UnexpectedDisclosure);
            }
        }
    }
}

fn validate_policy_configuration(policy: &VpPolicy, errors: &mut Vec<VpPolicyError>) {
    let status_constraint_without_status =
        policy.max_status_age_seconds.is_some() && !policy.require_status;
    let qeaa_constraint_without_qeaa = (policy.min_qeaa_profile.is_some()
        || policy.min_identity_proofing_level.is_some())
        && !policy.require_qeaa;
    let mut required_paths = std::collections::BTreeSet::new();
    let duplicate_required_path = policy
        .required_claims
        .iter()
        .any(|claim| !required_paths.insert(claim.claim_path.as_str()));
    let invalid_operand = policy
        .required_claims
        .iter()
        .any(|claim| !operand_matches_mode(claim.mode, &claim.operand));
    if status_constraint_without_status
        || qeaa_constraint_without_qeaa
        || duplicate_required_path
        || invalid_operand
    {
        errors.push(VpPolicyError::PolicyMisconfiguration);
    }
}

fn operand_matches_mode(mode: DisclosureMode, operand: &PredicateOperand) -> bool {
    match (mode, operand) {
        (DisclosureMode::Hidden | DisclosureMode::Reveal, PredicateOperand::None)
        | (DisclosureMode::Eq, PredicateOperand::Value(_))
        | (DisclosureMode::Gte | DisclosureMode::Lte, PredicateOperand::Threshold(_)) => true,
        (DisclosureMode::Range, PredicateOperand::Range { min, max }) => min <= max,
        (DisclosureMode::MemberOfSet, PredicateOperand::Set(values)) => !values.is_empty(),
        _ => false,
    }
}

fn validate_status(
    policy: &VpPolicy,
    status: Option<StatusContext>,
    errors: &mut Vec<VpPolicyError>,
) {
    let Some(status) = status else {
        if policy.require_status {
            errors.push(VpPolicyError::StatusCheckFailed);
        }
        return;
    };

    if status.revoked {
        errors.push(VpPolicyError::CredentialRevoked);
    }
    if status.suspended {
        errors.push(VpPolicyError::CredentialSuspended);
    }
    if !status.checked {
        if policy.require_status {
            errors.push(VpPolicyError::StatusCheckFailed);
        }
        return;
    }

    // A configured freshness bound cannot be satisfied by status material of
    // unknown age; missing age is treated as too old.
    if let Some(max_age) = policy.max_status_age_seconds {
        match status.age_seconds {
            Some(age) if age < max_age => {}
            _ => errors.push(VpPolicyError::StatusTooOld),
        }
    }
}

fn validate_qeaa(
    policy: &VpPolicy,
    qeaa: Option<&QeaaContext<'_>>,
    errors: &mut Vec<VpPolicyError>,
) {
    if !policy.require_qeaa {
        return;
    }

    let Some(qeaa) = qeaa else {
        errors.push(VpPolicyError::QeaaRequired);
        return;
    };

    if !qeaa.verified {
        errors.push(VpPolicyError::QeaaRequired);
    }

    if let Some(required_profile) = policy.min_qeaa_profile.as_deref() {
        let required_rank = qeaa_profile_rank(required_profile);
        let actual_rank = qeaa.profile.and_then(qeaa_profile_rank);
        if !matches!((required_rank, actual_rank), (Some(required), Some(actual)) if actual >= required)
        {
            errors.push(VpPolicyError::QeaaProfileMismatch);
        }
    }

    if let Some(min_rank) = policy.min_identity_proofing_level {
        match qeaa.identity_proofing_rank {
            Some(rank) if rank >= min_rank => {}
            _ => errors.push(VpPolicyError::QeaaLevelInsufficient),
        }
    }
}

fn qeaa_profile_rank(profile: &str) -> Option<u64> {
    let version = profile.strip_prefix("QEAA-ETSI-")?;
    let (major, minor) = version.split_once('.')?;
    let major = major.parse::<u32>().ok()?;
    let minor = minor.parse::<u32>().ok()?;
    u64::from(major)
        .checked_mul(1_000_000)
        .and_then(|base| base.checked_add(u64::from(minor)))
}
