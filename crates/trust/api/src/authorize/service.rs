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

include!("generated/service_models_api.rs");

include!("generated/service_methods_api.rs");

impl TrustedListServiceId {
    fn new_impl(document_sha256: [u8; 32], provider_index: usize, service_index: usize) -> Self {
        Self {
            document_sha256,
            provider_index,
            service_index,
        }
    }

    fn document_sha256_impl(&self) -> [u8; 32] {
        self.document_sha256
    }

    fn provider_index_impl(&self) -> usize {
        self.provider_index
    }

    fn service_index_impl(&self) -> usize {
        self.service_index
    }
}

impl TrustedListServiceAuthorization<'_> {
    fn service_impl(&self) -> TrustedListServiceId {
        self.service
    }

    fn service_type_impl(&self) -> &TrustServiceType {
        self.service_type
    }

    fn status_impl(&self) -> &TrustServiceStatus {
        self.status
    }

    fn effective_from_impl(&self) -> TslTimestamp {
        self.effective_from
    }

    fn effective_until_impl(&self) -> Option<TslTimestamp> {
        self.effective_until
    }

    fn matched_spki_sha256_impl(&self) -> [u8; 32] {
        self.matched_spki_sha256
    }

    fn evaluated_at_impl(&self) -> OffsetDateTime {
        self.evaluated_at
    }

    fn purpose_impl(&self) -> AuthorizationPurpose {
        self.purpose
    }
}

include!("generated/service_providers_api.rs");

fn authorize_issuer_for_service_impl<'list, L>(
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
        matched_spki_sha256: *reallyme_crypto::sha2::digest(&matched.certificate.spki_der)
            .as_bytes(),
        evaluated_at: decision.evidence().evaluated_at,
        purpose,
    })
}
