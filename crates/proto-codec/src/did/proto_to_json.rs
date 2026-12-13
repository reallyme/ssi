// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::did::mapping::{
    attestation::attestation_from_proto, data_integrity_proof::di_proof_from_proto,
    domain_verification::domain_from_proto, service::service_from_proto,
    update_policy::update_policy_from_proto, verification_method::vm_from_proto,
};
use crate::did::DidProtoCodecError;

use buffa_types::sensitive::{__buffa::oneof::value::Kind, Value};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_did_types::{Controller, DIDDocument};
use reallyme_ssi_proto::generated::proto::meid::did::v1::DIDDocument as PbDIDDocument;
use zeroize::Zeroizing;

/// Convert the authoritative did:me protobuf projection into the Rust DID document model.
pub fn proto_to_json(p: &PbDIDDocument) -> Result<DIDDocument, DidProtoCodecError> {
    // Fill the cleanup owner before fallible conversions can leave partially
    // mapped verification methods, endpoints, or attestations behind.
    let mut document = Zeroizing::new(DIDDocument::default());
    document.controller = project_controller(
        p.controller
            .as_option()
            .ok_or(DidProtoCodecError::MissingRequiredField)?,
    )?;
    document.context = p
        .context
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();
    document.id = p.id.as_ref().to_owned();
    document.also_known_as = p
        .also_known_as
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();
    document.sequence = p.sequence;
    document.prev = p.prev.as_ref().map(|text| text.as_ref().to_owned());
    document.nonce = p.nonce.as_ref().map(|nonce| bytes_to_base64url(nonce));
    document.hardware_bound = p.hardware_bound;
    document.biometric_protected = p.biometric_protected;
    document.user_verification_method = non_empty(&p.user_verification_method);
    document.device_model = non_empty(&p.device_model);
    document.core_cbor = bytes_to_base64url(&p.core_cbor);
    document.current_core = p.current_core.as_ref().to_owned();
    document.key_history = p
        .key_history
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();

    for method in &p.verification_method {
        document.verification_method.push(vm_from_proto(method)?);
    }

    document.authentication = p
        .authentication
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();
    document.assertion_method = p
        .assertion_method
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();
    document.capability_invocation = p
        .capability_invocation
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();
    document.key_agreement = p
        .key_agreement
        .iter()
        .map(|text| text.as_ref().to_owned())
        .collect();
    for service in &p.service {
        document.service.push(service_from_proto(service)?);
    }

    document.update_policy = Some(update_policy_from_proto(
        p.update_policy
            .as_option()
            .ok_or(DidProtoCodecError::MissingRequiredField)?,
    ));
    for attestation in &p.attestations {
        document
            .attestations
            .push(attestation_from_proto(attestation)?);
    }
    document.data_integrity_proof = p.proof.as_option().map(di_proof_from_proto);
    for verification in &p.domain_verification {
        document
            .domain_verification
            .push(domain_from_proto(verification)?);
    }
    document.eudi_level_of_assurance = non_empty(&p.eudi_level_of_assurance);
    document.eudi_schema_version = non_empty(&p.eudi_schema_version);

    Ok(core::mem::take(&mut *document))
}

fn project_controller(ctrl: &Value) -> Result<Controller, DidProtoCodecError> {
    match ctrl.kind.as_ref() {
        Some(Kind::StringValue(value)) => Ok(Controller::Single(value.as_ref().to_owned())),
        Some(Kind::ListValue(list)) => {
            let mut out = Zeroizing::new(Vec::with_capacity(list.values.len()));
            for value in &list.values {
                match value.kind.as_ref() {
                    Some(Kind::StringValue(item)) => out.push(item.as_ref().to_owned()),
                    _ => return Err(DidProtoCodecError::InvalidController),
                }
            }
            Ok(Controller::Multiple(core::mem::take(&mut *out)))
        }
        _ => Err(DidProtoCodecError::InvalidController),
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}
