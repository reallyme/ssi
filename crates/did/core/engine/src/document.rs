// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::canonical::{cbor_to_json_value, Canonical};
use crate::core::DidCore;
use crate::error::DidCoreError;

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_did_types::{
    Attestation, Controller, DIDDocument, DataIntegrityProof, DomainVerification, Service,
    UpdatePolicy, VerificationMethod,
};

include!("generated/document_operations_api.rs");

fn default_context_impl() -> Vec<String> {
    vec![
        "https://www.w3.org/ns/did/v1".into(),
        "https://w3id.org/security/multikey/v1".into(),
        "https://did-me.org/ns/did-me/v1".into(),
    ]
}

include!("generated/document_models_api.rs");

fn project_did_document_impl(input: DocumentProjection<'_>) -> Result<DIDDocument, DidCoreError> {
    let core_cbor_bytes = zeroize::Zeroizing::new(input.core.canonical_cbor()?);
    project_from_encoded_core(input, &core_cbor_bytes)
}

pub(crate) fn project_from_encoded_core(
    input: DocumentProjection<'_>,
    core_cbor_bytes: &[u8],
) -> Result<DIDDocument, DidCoreError> {
    project_from_encoded_core_with_context(input, core_cbor_bytes, default_context())
}

pub(crate) fn project_from_encoded_core_with_context(
    input: DocumentProjection<'_>,
    core_cbor_bytes: &[u8],
    context: Vec<String>,
) -> Result<DIDDocument, DidCoreError> {
    let services: Vec<Service> = input
        .core
        .services
        .iter()
        .map(|cs| {
            Ok(Service {
                id: cs.id.clone(),
                service_type: cs.service_type.clone(),
                service_endpoint: cbor_to_json_value(&cs.service_endpoint)?,
            })
        })
        .collect::<Result<Vec<_>, DidCoreError>>()?;

    let controller = match input.core.controller.as_slice() {
        [only] => Controller::Single(only.clone()),
        _ => Controller::Multiple(input.core.controller.clone()),
    };
    let update_policy = Some(UpdatePolicy {
        allowed_verification_methods: input
            .core
            .update_policy
            .allowed_verification_methods
            .clone(),
        threshold: input.core.update_policy.threshold,
    });

    Ok(DIDDocument {
        context,
        id: input.core.id.clone(),
        controller,

        also_known_as: input.also_known_as,

        sequence: input.core.sequence,
        prev: input.core.prev.clone(),
        nonce: input
            .core
            .nonce
            .as_ref()
            .map(|nonce| bytes_to_base64url(nonce)),

        hardware_bound: input.hardware_bound,
        biometric_protected: input.biometric_protected,
        user_verification_method: input.user_verification_method,
        device_model: input.device_model,

        core_cbor: bytes_to_base64url(core_cbor_bytes),
        current_core: input.core_cid.to_string(),

        key_history: input.key_history,

        verification_method: input.verification_method,

        authentication: input.core.authentication.clone(),
        assertion_method: input.core.assertion.clone(),
        capability_invocation: input.capability_invocation,
        key_agreement: input.core.key_agreement.clone(),

        service: services,

        update_policy,

        attestations: input.attestations,

        data_integrity_proof: input.data_integrity_proof,

        domain_verification: input.domain_verification,
        eudi_level_of_assurance: input.eudi_level_of_assurance,
        eudi_schema_version: input.eudi_schema_version,
    })
}
