// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use url::Url;

use crate::{country::is_iso_3166_alpha_2, ConformanceError, CredentialFormatSet, Result};

const MAX_TEXT_BYTES: usize = 256;
const MAX_TRANSACTION_TYPES: usize = 256;
const MAX_URI_BYTES: usize = 2_048;
const MAX_REVOCATION_NOTIFICATION_DELAY_SECONDS: u64 = 24 * 60 * 60;

include!("generated/wallet_core_models_api.rs");

#[derive(Clone, Copy, Eq, PartialEq)]
enum WalletGateState {
    Locked,
    Authenticated,
}

include!("generated/wallet_core_methods_api.rs");

impl WalletOperationGate {
    const fn new_impl() -> Self {
        Self {
            state: WalletGateState::Locked,
        }
    }

    fn record_successful_authentication_impl(&mut self) -> Result<()> {
        if matches!(self.state, WalletGateState::Authenticated) {
            return Err(ConformanceError::InvalidWalletAuthenticationState);
        }
        self.state = WalletGateState::Authenticated;
        Ok(())
    }

    fn lock_impl(&mut self) {
        self.state = WalletGateState::Locked;
    }

    fn authorize_impl(&self, operation: WalletOperation) -> Result<()> {
        if matches!(operation, WalletOperation::AuthenticateUser)
            || matches!(self.state, WalletGateState::Authenticated)
        {
            Ok(())
        } else {
            Err(ConformanceError::WalletUserAuthenticationRequired)
        }
    }
}

impl Default for WalletOperationGate {
    fn default() -> Self {
        Self::new()
    }
}

include!("generated/wallet_core_operations_api.rs");

fn validate_wallet_cryptographic_capabilities_impl(
    facts: WalletCryptographicCapabilities,
) -> Result<()> {
    if facts.wscd_present
        && facts.protected_component_channel
        && facts.high_assurance_operation_profile
        && facts.exclusive_critical_asset_execution
        && facts.secure_key_generation
        && facts.secure_erasure
        && facts.proof_of_possession
        && facts.private_key_lifetime_protection
        && facts.enisa_agreed_mechanisms_only
    {
        Ok(())
    } else {
        Err(ConformanceError::InvalidWalletCryptographicCapabilities)
    }
}

fn validate_wallet_format_capabilities_impl(formats: CredentialFormatSet) -> Result<()> {
    if formats.supports_all_etsi_formats() {
        Ok(())
    } else {
        Err(ConformanceError::IncompleteWalletCredentialFormatSupport)
    }
}

fn validate_wallet_attestation_revocation_impl(
    event: &WalletAttestationRevocationEvent<'_>,
) -> Result<()> {
    if !valid_text(event.wallet_provider_identifier)
        || event.wallet_provider_identifier != event.revoking_actor_identifier
        || !valid_https_uri(event.public_policy_uri)
        || !valid_https_uri(event.public_status_uri)
        || !event.notification_included_reason_and_consequences
        || !event.notification_accessibility_requirements_met
        || !event.public_status_privacy_preserving
    {
        return Err(ConformanceError::InvalidWalletAttestationRevocation);
    }
    let notification_delay = event
        .user_notified_at
        .checked_sub(event.revoked_at)
        .ok_or(ConformanceError::InvalidWalletAttestationRevocation)?;
    if notification_delay > MAX_REVOCATION_NOTIFICATION_DELAY_SECONDS {
        return Err(ConformanceError::InvalidWalletAttestationRevocation);
    }
    Ok(())
}

fn validate_relying_party_pseudonym_impl(
    candidate: &RelyingPartyPseudonymBinding<'_>,
    existing: &[RelyingPartyPseudonymBinding<'_>],
) -> Result<()> {
    validate_pseudonym_binding(candidate)?;
    for binding in existing {
        validate_pseudonym_binding(binding)?;
        let same_relying_party =
            binding.relying_party_identifier == candidate.relying_party_identifier;
        let same_pseudonym = binding.pseudonym == candidate.pseudonym;
        if same_relying_party != same_pseudonym {
            return Err(ConformanceError::InvalidWalletPseudonymAllocation);
        }
    }
    Ok(())
}

fn validate_wallet_transaction_log_impl(
    entry: &WalletTransactionLogEntry<'_>,
    controls: WalletTransactionLogControls,
) -> Result<()> {
    if entry.timestamp == 0
        || !valid_transaction_kind(&entry.kind, entry.requested_types)
        || !valid_type_set(entry.requested_types, true)
        || !valid_type_set(entry.presented_types, true)
        || entry
            .presented_types
            .iter()
            .any(|presented| !entry.requested_types.contains(presented))
        || entry.portrait_related
            != (entry.requested_types.contains(&"portrait")
                || entry.presented_types.contains(&"portrait"))
        || !controls.integrity_protected
        || !controls.authenticity_protected
        || !controls.confidentiality_protected
        || !controls.authority_reports_logged
        || !controls.provider_access_requires_explicit_prior_consent
        || !controls.legally_bounded_retention
        || !controls.user_export_supported
    {
        return Err(ConformanceError::InvalidWalletTransactionLog);
    }
    if matches!(entry.outcome, TransactionOutcome::NotCompleted(_))
        && !entry.presented_types.is_empty()
    {
        return Err(ConformanceError::InvalidWalletTransactionLog);
    }
    Ok(())
}

fn valid_transaction_kind(kind: &WalletTransactionKind<'_>, requested_types: &[&str]) -> bool {
    match kind {
        WalletTransactionKind::RelyingPartyPresentation(relying_party) => {
            !requested_types.is_empty() && valid_relying_party_log_data(relying_party)
        }
        WalletTransactionKind::OtherWalletUnit {
            counterparty_identifier,
        } => valid_text(counterparty_identifier),
        WalletTransactionKind::ElectronicSignature { relying_party }
        | WalletTransactionKind::ElectronicSeal { relying_party } => {
            requested_types.is_empty()
                && relying_party
                    .as_ref()
                    .is_none_or(valid_relying_party_log_data)
        }
    }
}

fn valid_relying_party_log_data(data: &WalletRelyingPartyLogData<'_>) -> bool {
    valid_text(data.name)
        && valid_text(data.contact)
        && valid_text(data.identifier)
        && is_iso_3166_alpha_2(data.member_state)
}

include!("generated/wallet_core_evidence_api.rs");

fn evaluate_wallet_disclosure_policy_impl(
    policy: &WalletDisclosurePolicy<'_>,
    authenticated_relying_party: &str,
    access_certificate_root_sha256: Option<&[u8; 32]>,
) -> Result<()> {
    if !valid_text(authenticated_relying_party) {
        return Err(ConformanceError::InvalidEmbeddedDisclosurePolicy);
    }
    let permitted = match policy {
        WalletDisclosurePolicy::NoPolicy => true,
        WalletDisclosurePolicy::AuthorizedRelyingParties(identifiers) => {
            !identifiers.is_empty()
                && identifiers.iter().all(|identifier| valid_text(identifier))
                && identifiers.contains(&authenticated_relying_party)
        }
        WalletDisclosurePolicy::SpecificRootsOfTrust(roots) => {
            access_certificate_root_sha256.is_some_and(|root| roots.contains(root))
        }
    };
    if permitted {
        Ok(())
    } else {
        Err(ConformanceError::InvalidEmbeddedDisclosurePolicy)
    }
}

fn valid_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TEXT_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn validate_pseudonym_binding(binding: &RelyingPartyPseudonymBinding<'_>) -> Result<()> {
    if !valid_text(binding.relying_party_identifier)
        || binding.pseudonym.is_empty()
        || binding.pseudonym.len() > MAX_TEXT_BYTES
    {
        return Err(ConformanceError::InvalidWalletPseudonymAllocation);
    }
    Ok(())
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

fn valid_type_set(values: &[&str], allow_empty: bool) -> bool {
    if (!allow_empty && values.is_empty()) || values.len() > MAX_TRANSACTION_TYPES {
        return false;
    }
    values.iter().enumerate().all(|(index, value)| {
        valid_text(value) && !values.iter().take(index).any(|prior| prior == value)
    })
}
