// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ConformanceError, Result};

const TWENTY_FOUR_HOURS_SECONDS: u64 = 24 * 60 * 60;
const THIRTY_ONE_DAYS_SECONDS: u64 = 31 * TWENTY_FOUR_HOURS_SECONDS;
const MINIMUM_PRIVACY_STATUS_LIST_SIZE: u64 = 10_000;
const MAX_AUTHORIZATION_SERVER_BYTES: usize = 2_048;

include!("generated/wallet_attestation_models_api.rs");

include!("generated/wallet_attestation_operations_api.rs");

fn validate_wallet_attestation_profile_impl(facts: &WalletAttestationProfile<'_>) -> Result<()> {
    validate_wia_index_policy(&facts.wallet_instance_index_policy)?;
    validate_key_index_policy(&facts.key_attestation_index_policy)?;
    validate_status_period_selection(
        facts.now,
        facts.wallet_instance_status_expires_at,
        &facts.wallet_instance_status_period,
    )?;
    validate_status_period_selection(
        facts.now,
        facts.key_storage_status_expires_at,
        &facts.key_storage_status_period,
    )?;

    let integrity_to_expiry = facts
        .wallet_instance_expires_at
        .checked_sub(facts.wallet_integrity_verified_at)
        .ok_or(ConformanceError::InvalidWalletAttestationProfile)?;
    let required_status_horizon = facts
        .now
        .checked_add(THIRTY_ONE_DAYS_SECONDS)
        .ok_or(ConformanceError::InvalidWalletAttestationProfile)?;
    let pid_duration = facts
        .pid_expires_at
        .checked_sub(facts.pid_not_before)
        .ok_or(ConformanceError::InvalidWalletAttestationProfile)?;
    let long_lived_monitoring_valid = if pid_duration > TWENTY_FOUR_HOURS_SECONDS {
        facts
            .maximum_revocation_check_interval_seconds
            .is_some_and(|interval| interval != 0 && interval <= TWENTY_FOUR_HOURS_SECONDS)
    } else {
        true
    };
    let key_presence_valid = facts.credential_is_device_bound == facts.key_attestation_present;
    let proof_valid = if facts.key_attestation_present {
        matches!(
            facts.key_attestation_proof,
            Some(KeyAttestationProof::Jwt {
                signed_by_first_attested_key: true,
                nonce_valid: true,
            }) | Some(KeyAttestationProof::Attestation { nonce_valid: true })
        )
    } else {
        facts.key_attestation_proof.is_none()
    };
    let metadata_valid = if facts.credential_is_device_bound {
        facts.device_bound_metadata_supports_both_proof_types
    } else {
        facts.non_device_bound_metadata_omits_binding_parameters
    };
    let wia_status_size_valid = facts.wallet_instance_status_list_size
        >= MINIMUM_PRIVACY_STATUS_LIST_SIZE
        || facts.wallet_instance_minimum_size_exception_documented;

    if facts.wallet_instance_attestation_count == 0
        || facts.key_attestation_count == 0
        || !facts.wallet_instance_format_valid
        || !facts.key_attestation_format_valid
        || integrity_to_expiry >= TWENTY_FOUR_HOURS_SECONDS
        || facts.wallet_instance_expires_at <= facts.now
        || facts.wallet_instance_status_expires_at < required_status_horizon
        || facts.key_storage_status_expires_at < required_status_horizon
        || !facts.wallet_instance_sent_in_par_and_token_request
        || !facts.wallet_instance_proof_valid
        || !facts.wallet_instance_signature_and_trust_valid
        || !wia_status_size_valid
        || !key_presence_valid
        || !facts.separate_attestation_per_key_store
        || facts.attested_key_count == 0
        || facts.attested_key_count > facts.issuer_maximum_batch_size
        || !facts.public_keys_unique_across_attestations
        || !facts.key_attestation_single_use
        || !facts.attested_keys_in_described_store
        || !proof_valid
        || !metadata_valid
        || !facts.key_attestation_signature_and_trust_valid
        || (facts.credential_is_device_bound && !facts.pid_key_originates_from_wscd_attestation)
        || !facts.wallet_instance_content_valid
        || !facts.key_attestation_content_valid
        || !facts.wscd_assurance_claims_valid
        || !facts.token_status_lists_used
        || !facts.top_level_exp_not_used_for_status_maintenance
        || !facts.status_maintenance_committed_through_exp
        || !facts.credential_issuer_metadata_fetched
        || !facts.verifier_supports_all_required_algorithms
        || facts.pid_expires_at >= facts.wallet_instance_status_expires_at
        || facts.pid_expires_at >= facts.key_storage_status_expires_at
        || !long_lived_monitoring_valid
    {
        return Err(ConformanceError::InvalidWalletAttestationProfile);
    }
    Ok(())
}

fn validate_status_period_selection(
    now: u64,
    actual_expires_at: u64,
    selection: &StatusPeriodSelection<'_>,
) -> Result<()> {
    if selection.available_expires_at.is_empty()
        || selection.selected_expires_at != actual_expires_at
        || !selection
            .available_expires_at
            .contains(&selection.selected_expires_at)
    {
        return Err(ConformanceError::InvalidWalletAttestationProfile);
    }

    for (position, candidate) in selection.available_expires_at.iter().enumerate() {
        if *candidate <= now
            || selection
                .available_expires_at
                .iter()
                .take(position)
                .any(|prior| prior == candidate)
        {
            return Err(ConformanceError::InvalidWalletAttestationProfile);
        }
    }

    let Some(preferred_seconds) = selection.preferred_remaining_seconds else {
        return Ok(());
    };
    let preferred_expires_at = now
        .checked_add(preferred_seconds)
        .ok_or(ConformanceError::InvalidWalletAttestationProfile)?;
    if selection.selected_expires_at < preferred_expires_at
        || selection.available_expires_at.iter().any(|candidate| {
            *candidate >= preferred_expires_at && *candidate < selection.selected_expires_at
        })
    {
        return Err(ConformanceError::InvalidWalletAttestationProfile);
    }
    Ok(())
}

fn validate_wia_index_policy(policy: &WiaStatusIndexPolicy<'_>) -> Result<()> {
    match policy {
        WiaStatusIndexPolicy::FreshUnlinkable {
            current_index,
            prior_indexes,
        } => {
            if prior_indexes.contains(current_index) {
                return Err(ConformanceError::InvalidWalletAttestationProfile);
            }
        }
        WiaStatusIndexPolicy::PerIssuerReuse {
            authorization_server,
            current_index,
            prior_bindings,
            privacy_policy_discloses_reuse,
        } => {
            if !valid_server_identifier(authorization_server) || !privacy_policy_discloses_reuse {
                return Err(ConformanceError::InvalidWalletAttestationProfile);
            }
            for binding in *prior_bindings {
                if !valid_server_identifier(binding.authorization_server)
                    || (binding.index == *current_index
                        && binding.authorization_server != *authorization_server)
                    || (binding.authorization_server == *authorization_server
                        && binding.index != *current_index)
                {
                    return Err(ConformanceError::InvalidWalletAttestationProfile);
                }
            }
        }
    }
    Ok(())
}

fn validate_key_index_policy(policy: &KeyAttestationIndexPolicy<'_>) -> Result<()> {
    match policy {
        KeyAttestationIndexPolicy::TypeShared {
            revocation_restricted_to_type_vulnerability: true,
        } => Ok(()),
        KeyAttestationIndexPolicy::PerKeyAttestation {
            pairwise_unique: true,
            status_list_size,
            minimum_size_exception_documented,
            per_issuer_reuse,
        } if *status_list_size >= MINIMUM_PRIVACY_STATUS_LIST_SIZE
            || *minimum_size_exception_documented =>
        {
            if let Some(reuse) = per_issuer_reuse {
                validate_per_issuer_reuse(reuse)
            } else {
                Ok(())
            }
        }
        _ => Err(ConformanceError::InvalidWalletAttestationProfile),
    }
}

fn validate_per_issuer_reuse(reuse: &PerIssuerIndexReuse<'_>) -> Result<()> {
    validate_wia_index_policy(&WiaStatusIndexPolicy::PerIssuerReuse {
        authorization_server: reuse.authorization_server,
        current_index: reuse.current_index,
        prior_bindings: reuse.prior_bindings,
        privacy_policy_discloses_reuse: reuse.privacy_policy_discloses_reuse,
    })
}

fn valid_server_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_AUTHORIZATION_SERVER_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}
