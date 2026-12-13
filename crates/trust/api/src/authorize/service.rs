// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::X509Certificate;
use identity_trust_tsl_core::{TrustService, TrustServiceStatus, TrustServiceType, TslTimestamp};
use reallyme_trust_core::TrustDecision;
use time::OffsetDateTime;

use super::{
    authorize_issuer_in_list, service_states, timestamp_key, AuthenticatedTrustedList,
    CreationDeviceRequirement, EffectiveServiceState,
};
use crate::{AuthorizationPurpose, TrustApiError};

#[path = "service_proto.rs"]
mod proto;

pub use proto::TrustedListServiceProtoError;

pub(super) struct ServiceMatch<'chain, 'list> {
    pub(super) certificate: &'chain X509Certificate,
    pub(super) state: EffectiveServiceState<'list>,
}

pub(super) fn is_selected(service: &TrustService, selected: Option<&TrustService>) -> bool {
    selected.is_none_or(|selected| core::ptr::eq(service, selected))
}

/// Address of a service row within one authenticated trusted-list document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedListServiceId {
    document_sha256: [u8; 32],
    provider_index: usize,
    service_index: usize,
}

impl TrustedListServiceId {
    /// Uses zero-based indices into the authenticated providers and services.
    pub fn new(document_sha256: [u8; 32], provider_index: usize, service_index: usize) -> Self {
        Self {
            document_sha256,
            provider_index,
            service_index,
        }
    }

    /// SHA-256 of the authenticated source document.
    pub fn document_sha256(&self) -> [u8; 32] {
        self.document_sha256
    }

    /// Zero-based provider index within the authenticated list.
    pub fn provider_index(&self) -> usize {
        self.provider_index
    }

    /// Zero-based service index within the authenticated provider.
    pub fn service_index(&self) -> usize {
        self.service_index
    }
}

/// Successful authorization for one service row at the trust decision's time.
#[derive(Debug)]
pub struct TrustedListServiceAuthorization<'list> {
    service: TrustedListServiceId,
    service_type: &'list TrustServiceType,
    status: &'list TrustServiceStatus,
    effective_from: TslTimestamp,
    effective_until: Option<TslTimestamp>,
    matched_spki_sha256: [u8; 32],
    evaluated_at: OffsetDateTime,
    purpose: AuthorizationPurpose,
}

impl TrustedListServiceAuthorization<'_> {
    /// Authenticated document and exact service row that satisfied the policy.
    pub fn service(&self) -> TrustedListServiceId {
        self.service
    }

    /// Type in the service state effective at evaluation time.
    pub fn service_type(&self) -> &TrustServiceType {
        self.service_type
    }

    /// Status in the service state effective at evaluation time.
    pub fn status(&self) -> &TrustServiceStatus {
        self.status
    }

    /// Inclusive start of the selected state in the authenticated service history.
    pub fn effective_from(&self) -> TslTimestamp {
        self.effective_from
    }

    /// Exclusive next state transition for the selected row, if published.
    /// This describes the row's status interval. Authorization applies at
    /// `evaluated_at` and still depends on list freshness and the chain policy.
    pub fn effective_until(&self) -> Option<TslTimestamp> {
        self.effective_until
    }

    /// SHA-256 of the matching chain certificate's DER SubjectPublicKeyInfo.
    pub fn matched_spki_sha256(&self) -> [u8; 32] {
        self.matched_spki_sha256
    }

    /// Trusted evaluation time from the sealed certificate trust decision.
    pub fn evaluated_at(&self) -> OffsetDateTime {
        self.evaluated_at
    }

    /// Purpose authorized by both the trust decision and the list policy.
    pub fn purpose(&self) -> AuthorizationPurpose {
        self.purpose
    }
}

/// Authorizes a sealed trust decision against an exact authenticated service row.
/// The row must be effective, identify a key in the verified chain, and apply
/// to the requested purpose. CA/QC qualification also considers other rows for
/// the same key under the existing list policy.
pub fn authorize_issuer_for_service<'list, L>(
    decision: &TrustDecision,
    list: &'list L,
    purpose: AuthorizationPurpose,
    service: TrustedListServiceId,
) -> Result<TrustedListServiceAuthorization<'list>, TrustApiError>
where
    L: AuthenticatedTrustedList + ?Sized,
{
    if list.authenticated_document_sha256() != Some(service.document_sha256) {
        return Err(TrustApiError::NotAuthorized);
    }
    let tsl = list.authenticated_list();
    let selected = tsl
        .providers
        .get(service.provider_index)
        .and_then(|provider| provider.services.get(service.service_index))
        .ok_or(TrustApiError::NotAuthorized)?;
    let matched = authorize_issuer_in_list(
        decision,
        tsl,
        purpose,
        CreationDeviceRequirement::None,
        Some(selected),
    )?;
    let effective_from = matched.state.status_starting_time();
    let effective_until = service_states(selected)
        .map(|state| state.status_starting_time())
        .filter(|time| timestamp_key(*time) > timestamp_key(effective_from))
        .min_by_key(|time| timestamp_key(*time));
    Ok(TrustedListServiceAuthorization {
        service,
        service_type: matched.state.service_type(),
        status: matched.state.status(),
        effective_from,
        effective_until,
        matched_spki_sha256: reallyme_crypto::sha2::digest(&matched.certificate.spki_der)
            .into_bytes(),
        evaluated_at: decision.evidence().evaluated_at,
        purpose,
    })
}
