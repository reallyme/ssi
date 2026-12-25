// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ConformanceError, IssuerInformationSummary, Result};
use url::Url;

const MAX_NOTIFICATION_ID_BYTES: usize = 128;

include!("generated/issuance_models_api.rs");

include!("generated/issuance_methods_api.rs");

impl CredentialFormatSet {
    const ALL: u8 = Self::SD_JWT_VC
        | Self::MSO_MDOC
        | Self::X509_ATTRIBUTE_CERTIFICATE
        | Self::JSON_LD_JOSE
        | Self::JSON_LD_SD_JWT;

    const fn new_impl(mask: u8) -> Self {
        Self(mask)
    }

    const fn is_empty_impl(self) -> bool {
        self.0 == 0
    }

    const fn contains_impl(self, format: u8) -> bool {
        self.0 & format == format
    }

    pub(crate) const fn is_valid(self) -> bool {
        self.0 & !Self::ALL == 0
    }

    pub(crate) const fn supports_all_etsi_formats(self) -> bool {
        self.is_valid() && self.0 == Self::ALL
    }
}

impl ReuseMethodSet {
    const ALL: u8 =
        Self::ONCE_ONLY | Self::LIMITED_TIME | Self::ROTATING_BATCH | Self::PER_RELYING_PARTY;

    const fn new_impl(mask: u8) -> Self {
        Self(mask)
    }

    const fn is_valid(self) -> bool {
        self.0 & !Self::ALL == 0
    }

    const fn contains(self, method: ReuseMethod) -> bool {
        let bit = match method {
            ReuseMethod::OnceOnly => Self::ONCE_ONLY,
            ReuseMethod::LimitedTime => Self::LIMITED_TIME,
            ReuseMethod::RotatingBatch => Self::ROTATING_BATCH,
            ReuseMethod::PerRelyingParty => Self::PER_RELYING_PARTY,
        };
        self.0 & bit == bit
    }
}

include!("generated/issuance_operations_api.rs");

fn validate_issuance_impl(facts: &IssuanceFacts<'_>) -> Result<()> {
    validate_metadata(&facts.metadata)?;
    validate_reuse_policy(facts.metadata.reuse_policy, facts.reuse_decision)?;
    validate_flow(&facts.flow)?;
    validate_proof(&facts.proof)?;

    if !facts.a128gcm_supported || !facts.a256gcm_supported {
        return Err(ConformanceError::MissingIssuanceCryptoSuite);
    }
    if !facts.openid4vci_security_policy_applied {
        return Err(ConformanceError::InvalidIssuanceFlow);
    }

    Ok(())
}

fn validate_eu_issuance_impl(facts: &IssuanceFacts<'_>) -> Result<()> {
    validate_issuance(facts)?;
    if !facts
        .metadata
        .issuer_information
        .registration_certificate_present()
        || facts
            .metadata
            .formats
            .contains(CredentialFormatSet::X509_ATTRIBUTE_CERTIFICATE)
    {
        return Err(ConformanceError::InvalidEuIssuanceProfile);
    }
    Ok(())
}

fn validate_metadata(metadata: &IssuerMetadataFacts<'_>) -> Result<()> {
    if !metadata.signed_metadata_valid
        || !metadata.access_certificate_signer
        || !metadata.protected_x5c_valid
        || metadata.formats.is_empty()
        || !metadata.batch_metadata_precedence_valid
        || !metadata.formats.is_valid()
    {
        return Err(ConformanceError::InvalidIssuerMetadata);
    }

    if let Some(policy) = metadata.disclosure_policy {
        validate_disclosure_policy(policy)?;
    }

    Ok(())
}

fn validate_reuse_policy(policy: ReusePolicy<'_>, decision: ReusePolicyDecision) -> Result<()> {
    if !decision.supported_methods.is_valid() {
        return Err(ConformanceError::InvalidReusePolicy);
    }
    match policy {
        ReusePolicy::OmittedUnrestricted if decision.selected_method.is_none() => Ok(()),
        ReusePolicy::OmittedUnrestricted => Err(ConformanceError::InvalidReusePolicy),
        ReusePolicy::Unsupported => Err(ConformanceError::InvalidReusePolicy),
        ReusePolicy::ArfAnnexIi { options } => {
            let options_valid = !options.is_empty() && options.iter().all(validate_reuse_option);
            let once_only = options
                .iter()
                .any(|option| option.details.contains(&ReuseMethod::OnceOnly));
            let limited_time = options
                .iter()
                .any(|option| option.details.contains(&ReuseMethod::LimitedTime));
            let base_mode_valid = once_only ^ limited_time;
            let first_supported = options
                .iter()
                .flat_map(|option| option.details.iter().copied())
                .find(|method| decision.supported_methods.contains(*method));
            let selection_valid =
                first_supported.is_some() && decision.selected_method == first_supported;
            if options_valid && base_mode_valid && selection_valid {
                Ok(())
            } else {
                Err(ConformanceError::InvalidReusePolicy)
            }
        }
    }
}

fn validate_reuse_option(option: &ReusePolicyOption<'_>) -> bool {
    if option.details.is_empty() {
        return false;
    }
    let once_only = option.details.contains(&ReuseMethod::OnceOnly);
    let limited_time = option.details.contains(&ReuseMethod::LimitedTime);
    let rotating_batch = option.details.contains(&ReuseMethod::RotatingBatch);
    let per_relying_party = option.details.contains(&ReuseMethod::PerRelyingParty);
    let batch_required = once_only || rotating_batch || per_relying_party;
    let batching_valid = !batch_required || option.batch_size.is_some_and(|size| size >= 2);
    let unused_threshold_valid = !once_only
        || matches!(
            (option.reissue_trigger_unused, option.batch_size),
            (Some(threshold), Some(size)) if threshold < size
        );
    let lifetime_required = limited_time || rotating_batch || per_relying_party;
    let timing_valid = !lifetime_required || option.reissue_trigger_lifetime_left_seconds.is_some();
    batching_valid && unused_threshold_valid && timing_valid
}

fn validate_disclosure_policy(policy: EmbeddedDisclosurePolicy) -> Result<()> {
    match policy {
        EmbeddedDisclosurePolicy::NoPolicy => Ok(()),
        EmbeddedDisclosurePolicy::AuthorizedRelyingParties { entries_valid }
        | EmbeddedDisclosurePolicy::SpecificRootsOfTrust { entries_valid }
            if entries_valid =>
        {
            Ok(())
        }
        EmbeddedDisclosurePolicy::AuthorizedRelyingParties { .. }
        | EmbeddedDisclosurePolicy::SpecificRootsOfTrust { .. } => {
            Err(ConformanceError::InvalidEmbeddedDisclosurePolicy)
        }
    }
}

fn validate_flow(flow: &IssuanceFlow<'_>) -> Result<()> {
    if flow.authorization_code_supported
        && flow.pre_authorized_code_condition_met
        && flow.eu_eaa_offer_scheme_supported
        && flow.credential_offer_grant_valid
        && flow.wallet_instance_attestation_present
        && flow.wallet_instance_proof_valid
        && flow.wallet_instance_attestation_valid
    {
        validate_notification(flow.notification)
    } else {
        Err(ConformanceError::InvalidIssuanceFlow)
    }
}

fn validate_notification(notification: NotificationRequest<'_>) -> Result<()> {
    let NotificationRequest::Sent {
        endpoint,
        notification_id,
        event: _,
    } = notification
    else {
        return Ok(());
    };

    let identifier_valid = !notification_id.is_empty()
        && notification_id.len() <= MAX_NOTIFICATION_ID_BYTES
        && notification_id.trim() == notification_id
        && notification_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'));
    if !identifier_valid {
        return Err(ConformanceError::InvalidNotificationRequest);
    }

    let parsed = Url::parse(endpoint).map_err(|_| ConformanceError::InvalidNotificationRequest)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ConformanceError::InvalidNotificationRequest);
    }

    Ok(())
}

fn validate_proof(proof: &CredentialProofFacts) -> Result<()> {
    if proof.exactly_one_proof_mechanism
        && proof.nonce_valid
        && proof.wallet_unit_attestation_valid
        && proof.proof_signature_valid
        && proof.credential_count_matches_keys
        && proof.one_distinct_key_per_credential
    {
        Ok(())
    } else {
        Err(ConformanceError::InvalidCredentialProof)
    }
}

include!("generated/issuance_limits_api.rs");
