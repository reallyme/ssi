// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::encode_json::encode_guarded_json_with_limit;
use identity_core_primitives::validate_json::decode_guarded_json;
use reallyme_did_core::validate::validate_services;
use reallyme_did_types::DIDDocument;
use reallyme_did_types::Service;
use reallyme_keys::KeySet;
use reallyme_ssi_proto::generated::legacy_json::__buffa::oneof::legacy_json_value::Kind;
use reallyme_ssi_proto::generated::proto::meid::did::v1::MessagingServiceEndpoint;

const MAX_MESSAGING_ENDPOINT_BYTES: usize = 1_048_576;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::DidApiError;
use crate::rotate::rotate_keys;
use crate::update::{update_did, UpdateConfig};
use crate::validate::{
    validate_did, validate_did_chain_from_trusted_head, validate_did_consistency,
    validate_did_transition, DidTrustedHead, DomainVerificationEnv,
};

const MESSAGING_SERVICE_TYPE: &str = "MessagingService";

include!("generated/messaging_models_api.rs");

impl core::fmt::Debug for MessagingPreKeySnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("MessagingPreKeySnapshot(<redacted>)")
    }
}

impl Zeroize for MessagingPreKeySnapshot {
    fn zeroize(&mut self) {
        self.did.zeroize();
        self.sequence.zeroize();
        self.current_core.zeroize();
        self.service_id.zeroize();
        self.uri.zeroize();
        self.pre_keys.zeroize();
    }
}

impl Drop for MessagingPreKeySnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MessagingPreKeySnapshot {}

include!("generated/messaging_operations_api.rs");

fn discover_messaging_pre_keys_impl(
    doc: &DIDDocument,
) -> Result<Vec<MessagingPreKeySnapshot>, DidApiError> {
    let validation = validate_did(doc, no_domain_env());
    if !validation.ok {
        return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
    }
    extract_messaging_pre_keys(doc)
}

fn discover_messaging_pre_keys_from_chain_impl(
    chain: &[DIDDocument],
    trusted_head: DidTrustedHead<'_>,
    minimum_sequence: u64,
) -> Result<Vec<MessagingPreKeySnapshot>, DidApiError> {
    let head = chain
        .last()
        .ok_or(DidApiError::MessagingPreKeyDiscoveryInvalid)?;
    let validation = validate_did_chain_from_trusted_head(chain, trusted_head, no_domain_env());
    if !validation.ok {
        return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
    }
    if minimum_sequence == 0 || head.sequence < minimum_sequence {
        return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
    }
    extract_messaging_pre_keys(head)
}

/// Read MessagingService pre-keys from controller-held local state.
///
/// The document is checked for self-consistency only; this is never a sender
/// discovery path. Callers must authenticate the transition they produce from
/// it with `validate_did_transition`.
pub(crate) fn discover_controller_messaging_pre_keys(
    doc: &DIDDocument,
) -> Result<Vec<MessagingPreKeySnapshot>, DidApiError> {
    if !validate_did_consistency(doc, no_domain_env()).ok {
        return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
    }
    extract_messaging_pre_keys(doc)
}

fn no_domain_env() -> DomainVerificationEnv<'static> {
    DomainVerificationEnv {
        resolve_txt: None,
        fetch_url: None,
    }
}

fn extract_messaging_pre_keys(
    doc: &DIDDocument,
) -> Result<Vec<MessagingPreKeySnapshot>, DidApiError> {
    if doc.id.is_empty() || doc.current_core.is_empty() {
        return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
    }

    let mut snapshots = Vec::new();

    for service in doc
        .service
        .iter()
        .filter(|service| service.service_type == MESSAGING_SERVICE_TYPE)
    {
        let invalid = || DidApiError::MessagingPreKeyDiscoveryInvalid;
        if !matches!(service.service_endpoint.kind, Some(Kind::ObjectValue(_)))
            || !service.service_endpoint.is_well_formed(32, 16_384)
        {
            return Err(invalid());
        }
        // Use the generated endpoint's field names, aliases and admission
        // rules without allocating an intermediate unprotected value tree.
        let bytes =
            encode_guarded_json_with_limit(&service.service_endpoint, MAX_MESSAGING_ENDPOINT_BYTES)
                .map_err(|_| invalid())?;
        let endpoint: MessagingServiceEndpoint = buffa::DecodeOptions::new()
            .decode_json_from_slice(&bytes)
            .map_err(|_| invalid())?;
        if endpoint.uri.is_empty()
            || endpoint.pre_keys.is_empty()
            || endpoint.pre_keys.iter().any(|key| key.is_empty())
        {
            return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
        }
        let uri = endpoint.uri.as_ref();
        let pre_keys = endpoint
            .pre_keys
            .iter()
            .map(|key| key.as_ref().to_owned())
            .collect();

        snapshots.push(MessagingPreKeySnapshot {
            did: doc.id.clone(),
            sequence: doc.sequence,
            current_core: doc.current_core.clone(),
            service_id: service.id.clone(),
            uri: uri.to_owned(),
            pre_keys,
        });
    }

    if snapshots.is_empty() {
        return Err(DidApiError::MessagingPreKeyDiscoveryInvalid);
    }

    Ok(snapshots)
}

fn designate_messaging_pre_keys_impl(
    old_doc: &DIDDocument,
    ks: &KeySet,
    service_id: String,
    uri: String,
    pre_keys: Vec<String>,
    created: Option<String>,
) -> Result<(DIDDocument, KeySet), DidApiError> {
    let services = services_with_designated_pre_keys(old_doc, service_id, uri, pre_keys)
        .ok_or(DidApiError::MessagingPreKeyDesignationInvalid)?;
    let mut proposed = old_doc.clone();
    proposed.service.clone_from(&services);
    if !validate_services(&proposed).ok {
        return Err(DidApiError::MessagingPreKeyDesignationInvalid);
    }

    let (doc, new_ks) = update_did(
        old_doc,
        ks,
        UpdateConfig {
            services: Some(services),
            also_known_as: None,
            hardware_bound: None,
            biometric_protected: None,
            user_verification_method: None,
            device_model: None,
            allowed: None,
            threshold: None,
            deactivate: false,
            domain_verification: None,
            rotate_vms: None,
            authentication: None,
            assertion: None,
            invocation: None,
            key_agreement: None,
            created,
        },
    )?;

    // The new document is authenticated against the controller's current state.
    if !validate_did_transition(old_doc, &doc, no_domain_env()).ok {
        return Err(DidApiError::MessagingPreKeyDesignationInvalid);
    }
    extract_messaging_pre_keys(&doc).map_err(|source| {
        DidApiError::from_component(source, DidApiError::MessagingPreKeyDesignationInvalid)
    })?;

    Ok((doc, new_ks))
}

fn rotate_messaging_pre_keys_impl(
    old_doc: &DIDDocument,
    ks: &KeySet,
    service_id: &str,
    created: Option<String>,
) -> Result<(DIDDocument, KeySet), DidApiError> {
    // The rotated result is authenticated as a transition from `old_doc`
    // before it is returned.
    let snapshot = discover_controller_messaging_pre_keys(old_doc)?
        .into_iter()
        .find(|snapshot| snapshot.service_id == service_id)
        .ok_or(DidApiError::MessagingPreKeyDiscoveryInvalid)?;

    let (doc, new_ks) = rotate_keys(old_doc, ks, &snapshot.pre_keys, created)?;
    if !validate_did_transition(old_doc, &doc, no_domain_env()).ok {
        return Err(DidApiError::UpdateRejected);
    }
    Ok((doc, new_ks))
}

pub(crate) fn services_with_designated_pre_keys(
    doc: &DIDDocument,
    service_id: String,
    uri: String,
    pre_keys: Vec<String>,
) -> Option<Vec<Service>> {
    if service_id.is_empty() || uri.is_empty() || pre_keys.is_empty() {
        return None;
    }

    let mut endpoint = MessagingServiceEndpoint::default().with_uri(uri);
    endpoint.pre_keys = pre_keys.into_iter().map(Into::into).collect();
    let bytes = encode_guarded_json_with_limit(&endpoint, MAX_MESSAGING_ENDPOINT_BYTES).ok()?;
    let endpoint = decode_guarded_json(&bytes).ok()?;

    let service = Service {
        id: service_id.clone(),
        service_type: MESSAGING_SERVICE_TYPE.to_owned(),
        service_endpoint: endpoint,
    };

    let mut services = doc.service.clone();
    match services
        .iter()
        .position(|candidate| candidate.id == service_id)
    {
        Some(index) => *services.get_mut(index)? = service,
        None => services.push(service),
    }

    Some(services)
}
