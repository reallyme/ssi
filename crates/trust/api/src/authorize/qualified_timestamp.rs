// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::X509Certificate;
use identity_trust_tsl_core::{TrustService, TrustServiceStatus, TrustServiceType, TrustedList};
use time::OffsetDateTime;

use crate::TrustApiError;

use super::{
    effective_service_state, verify_service_status, verify_trusted_list_freshness_at,
    EffectiveServiceState,
};

pub(crate) fn authorize_timestamp_signer(
    signer: &X509Certificate,
    generated_at: OffsetDateTime,
    trusted_list: &TrustedList,
    endpoint: Option<&str>,
) -> Result<(), TrustApiError> {
    verify_trusted_list_freshness_at(trusted_list, generated_at)?;
    let mut matching = trusted_list
        .services()
        .filter_map(|service| effective_service_state(service, generated_at))
        .filter(|state| state.matches_certificate(signer));
    let selected = matching.next().ok_or(TrustApiError::NotAuthorized)?;
    // A shared or ambiguous service identity cannot give this signer a
    // qualification that conflicts with an independently listed state.
    if matching.next().is_some() {
        return Err(TrustApiError::ServiceStatusUnknown);
    }
    verify_service_status(selected)?;
    match selected.service_type() {
        TrustServiceType::QualifiedTimestamp => {
            if let Some(endpoint) = endpoint {
                match selected {
                    EffectiveServiceState::Current(service)
                        if published_endpoint(service, endpoint) => {}
                    _ => return Err(TrustApiError::NotAuthorized),
                }
            }
            Ok(())
        }
        TrustServiceType::Other(_) => Err(TrustApiError::ServiceTypeUnknown),
        _ => Err(TrustApiError::ServiceTypeMismatch),
    }
}

pub(crate) fn authorize_timestamp_endpoint(
    endpoint: &str,
    at: OffsetDateTime,
    trusted_list: &TrustedList,
) -> Result<(), TrustApiError> {
    verify_trusted_list_freshness_at(trusted_list, at)?;
    if trusted_list.services().any(|service| {
        matches!(
            effective_service_state(service, at),
            Some(EffectiveServiceState::Current(current))
                if current.status == TrustServiceStatus::Granted
                    && current.service_type == TrustServiceType::QualifiedTimestamp
                    && published_endpoint(current, endpoint)
        )
    }) {
        Ok(())
    } else {
        Err(TrustApiError::NotAuthorized)
    }
}

fn published_endpoint(service: &TrustService, expected: &str) -> bool {
    service
        .supply_points
        .iter()
        .any(|uri| uri.as_str() == expected)
}
