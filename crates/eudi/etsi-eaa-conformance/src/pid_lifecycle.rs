// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use url::Url;

use crate::{country::is_iso_3166_alpha_2, ConformanceError, Result};

const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_URI_BYTES: usize = 2_048;
const MAX_REVOCATION_NOTIFICATION_DELAY_SECONDS: u64 = 24 * 60 * 60;

include!("generated/pid_lifecycle_models_api.rs");

include!("generated/pid_lifecycle_operations_api.rs");

fn validate_pid_issuance_authorization_impl(facts: &PidIssuanceAuthorization<'_>) -> Result<()> {
    if !valid_identifier(facts.provider_identifier)
        || facts.provider_identifier != facts.credential_issuer_identifier
        || !facts.electronic_identification_scheme_authorized
        || !facts.high_assurance_enrollment_complete
        || !facts.identity_proofing_complete
        || !facts.wallet_unit_attestation_valid
        || !facts.wallet_solution_accepted
        || !facts.authentication_data_complete
        || !facts.cryptographically_bound_to_authenticated_wallet
    {
        return Err(ConformanceError::InvalidPidIssuanceAuthorization);
    }
    Ok(())
}

fn validate_pid_allocation_impl(
    candidate: &PidAllocationKey<'_>,
    existing: &[PidAllocationKey<'_>],
) -> Result<()> {
    validate_allocation_key(candidate)?;
    for allocation in existing {
        validate_allocation_key(allocation)?;
        if allocation.member_state != candidate.member_state {
            continue;
        }
        let same_subject = allocation.subject_reference == candidate.subject_reference;
        let same_pid = allocation.pid_identifier == candidate.pid_identifier;
        if same_subject != same_pid {
            return Err(ConformanceError::NonUniquePidAllocation);
        }
    }
    Ok(())
}

fn validate_pid_revocation_impl(event: &PidRevocationEvent<'_>) -> Result<()> {
    if !valid_identifier(event.issuer_identifier)
        || event.issuer_identifier != event.revoking_actor_identifier
        || !valid_https_uri(event.public_policy_uri)
        || !valid_https_uri(event.public_status_uri)
        || !event.secure_notification_included_reason
        || !event.public_status_privacy_preserving
        || !event.irreversible
        || !event.unlinkability_enabled_when_identity_not_required
    {
        return Err(ConformanceError::InvalidPidRevocation);
    }
    let delay = event
        .user_notified_at
        .checked_sub(event.revoked_at)
        .ok_or(ConformanceError::InvalidPidRevocation)?;
    if delay > MAX_REVOCATION_NOTIFICATION_DELAY_SECONDS {
        return Err(ConformanceError::InvalidPidRevocation);
    }
    Ok(())
}

fn validate_allocation_key(key: &PidAllocationKey<'_>) -> Result<()> {
    if !is_iso_3166_alpha_2(key.member_state)
        || key.subject_reference.is_empty()
        || key.subject_reference.len() > MAX_IDENTIFIER_BYTES
        || key.pid_identifier.is_empty()
        || key.pid_identifier.len() > MAX_IDENTIFIER_BYTES
    {
        return Err(ConformanceError::NonUniquePidAllocation);
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_https_uri(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_URI_BYTES || value.trim() != value {
        return false;
    }
    let Ok(uri) = Url::parse(value) else {
        return false;
    };
    uri.scheme() == "https"
        && uri.host_str().is_some()
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.fragment().is_none()
}
