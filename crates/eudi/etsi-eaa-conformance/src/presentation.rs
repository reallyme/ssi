// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ConformanceError, Result};

include!("generated/presentation_models_api.rs");

include!("generated/presentation_methods_api.rs");

impl PresentationAuthorization<'_> {
    fn allows_impl(&self, claim: RegisteredClaim<'_>) -> bool {
        self.requested.contains(&claim)
            && (!self.registered_subset_only || self.registered.contains(&claim))
    }
}

include!("generated/presentation_operations_api.rs");

fn validate_sd_jwt_presentation_impl(facts: &SdJwtPresentationFacts) -> Result<()> {
    let binding_valid = if facts.credential_has_confirmation {
        facts.key_binding_jwt_present && facts.key_binding_signed_by_subject
    } else {
        !facts.key_binding_jwt_present || facts.key_binding_signed_by_subject
    };

    if binding_valid {
        Ok(())
    } else {
        Err(ConformanceError::InvalidSdJwtPresentation)
    }
}

fn validate_mdoc_presentation_impl(facts: &MdocPresentationFacts) -> Result<()> {
    if facts.server_retrieval_disabled
        && facts.reader_auth_on_every_request
        && facts.reader_auth_signed_by_access_key
        && facts.access_certificate_chain_valid
        && facts.request_info_present
        && facts.registrar_information_valid
        && facts.registration_certificate_condition_met
        && facts.device_response_valid
        && facts.issuer_signed_response_complete
        && facts.key_authorizations_restricted_to_transaction_data
        && facts.pid_device_key_transaction_signing_disabled
    {
        Ok(())
    } else {
        Err(ConformanceError::InvalidMdocPresentation)
    }
}

fn validate_openid4vp_presentation_impl(facts: &OpenId4VpPresentationFacts) -> Result<()> {
    validate_openid4vp_presentation_for_profile(EtsiPart2Profile::LatestV1_3_1, facts)
}

fn validate_openid4vp_presentation_for_profile_impl(
    profile: EtsiPart2Profile,
    facts: &OpenId4VpPresentationFacts,
) -> Result<()> {
    let common_valid = facts.non_api_profile_supported
        && facts.x509_hash_client_identifier
        && facts.verifier_registrar_information_valid
        && facts.registration_certificate_condition_met
        && facts.encryption_jwks_valid
        && facts.audience_valid
        && facts.request_object_signature_valid
        && facts.authorization_response_encrypted
        && facts.eu_eaap_scheme_supported
        && facts.request_by_reference
        && facts.protected_request_headers_valid;

    let api_valid = !facts.api_mediated_supported
        || (facts.unsigned_exchange_protocol_disabled
            && facts.api_discovery_minimized
            && facts.api_lifecycle_notifications
            && facts.api_global_opt_out);

    let edition_valid = match profile {
        EtsiPart2Profile::EuLegallyIncorporatedV1_2_1 => facts.api_mediated_supported,
        EtsiPart2Profile::LatestV1_3_1 => true,
    };

    if common_valid && api_valid && edition_valid {
        Ok(())
    } else {
        Err(ConformanceError::InvalidOpenId4VpPresentation)
    }
}

fn validate_eu_mediating_api_impl(facts: &EuMediatingApiFacts) -> Result<()> {
    if facts.both_protocols_supported
        && facts.registered_scheme_types_supported
        && facts.all_annex_formats_supported
        && facts.mdoc_api_profile_supported
        && facts.type_discovery_minimized
        && facts.lifecycle_notifications_supported
        && facts.global_api_disable_supported
        && facts.cross_device_proximity_verified
        && facts.haip_mdoc_profile_supported
        && facts.haip_sd_jwt_profile_supported
    {
        Ok(())
    } else {
        Err(ConformanceError::InvalidEuMediatingApiProfile)
    }
}

fn authorize_eu_presentation_impl<'a>(
    requested: &'a [RegisteredClaim<'a>],
    registered: &'a [RegisteredClaim<'a>],
    registration_status: RelyingPartyRegistrationStatus,
    failed_registration_policy: FailedRegistrationPolicy,
    overasking_policy: OveraskingPolicy,
    user_decision: PresentationUserDecision,
) -> Result<PresentationAuthorization<'a>> {
    validate_claim_set(requested)?;

    let registration_warning =
        !matches!(registration_status, RelyingPartyRegistrationStatus::Valid);
    if registration_warning
        && matches!(failed_registration_policy, FailedRegistrationPolicy::Reject)
    {
        return Err(ConformanceError::InvalidRelyingPartyRegistration);
    }

    let registered: &'a [RegisteredClaim<'a>] = if registration_warning {
        &[]
    } else {
        validate_claim_set(registered)?;
        registered
    };

    let overasking = requested.iter().any(|claim| !registered.contains(claim));
    if overasking
        && (matches!(overasking_policy, OveraskingPolicy::Reject)
            || (registered.is_empty()
                && matches!(overasking_policy, OveraskingPolicy::RegisteredSubsetOnly)))
    {
        return Err(ConformanceError::RelyingPartyOverasking);
    }

    let required_decision = match (registration_warning, overasking) {
        (false, false) => PresentationUserDecision::Approved,
        (true, false) => PresentationUserDecision::ApprovedAfterRegistrationWarning,
        (false, true) => PresentationUserDecision::ApprovedAfterOveraskingWarning,
        (true, true) => PresentationUserDecision::ApprovedAfterBothWarnings,
    };
    if user_decision != required_decision {
        return Err(ConformanceError::ExplicitPresentationApprovalRequired);
    }

    Ok(PresentationAuthorization {
        requested,
        registered,
        registered_subset_only: overasking
            && matches!(overasking_policy, OveraskingPolicy::RegisteredSubsetOnly),
    })
}

fn validate_claim_set(claims: &[RegisteredClaim<'_>]) -> Result<()> {
    const MAX_CLAIMS: usize = 256;
    const MAX_IDENTIFIER_BYTES: usize = 256;

    if claims.is_empty() || claims.len() > MAX_CLAIMS {
        return Err(ConformanceError::RelyingPartyOverasking);
    }
    for (index, claim) in claims.iter().enumerate() {
        let identifiers_valid = [claim.credential_type, claim.attribute]
            .into_iter()
            .all(|value| {
                !value.is_empty()
                    && value.len() <= MAX_IDENTIFIER_BYTES
                    && value.trim() == value
                    && !value.chars().any(char::is_control)
            });
        if !identifiers_valid || claims.iter().take(index).any(|prior| prior == claim) {
            return Err(ConformanceError::RelyingPartyOverasking);
        }
    }
    Ok(())
}
