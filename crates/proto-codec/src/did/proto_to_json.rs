// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::did::mapping::{
    attestation::attestation_from_proto, data_integrity_proof::di_proof_from_proto,
    domain_verification::domain_from_proto, service::service_from_proto,
    update_policy::update_policy_from_proto, verification_method::vm_from_proto,
};
use crate::did::DidProtoCodecError;

use buffa_types::google::protobuf::{value::Kind, Value};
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
    document.context.clone_from(&p.context);
    document.id.clone_from(&p.id);
    document.also_known_as.clone_from(&p.also_known_as);
    document.sequence = p.sequence;
    document.prev.clone_from(&p.prev);
    document.nonce = p.nonce.as_ref().map(|nonce| bytes_to_base64url(nonce));
    document.hardware_bound = p.hardware_bound;
    document.biometric_protected = p.biometric_protected;
    document.user_verification_method = non_empty(&p.user_verification_method);
    document.device_model = non_empty(&p.device_model);
    document.core_cbor = bytes_to_base64url(&p.core_cbor);
    document.current_core.clone_from(&p.current_core);
    document.key_history.clone_from(&p.key_history);

    for method in &p.verification_method {
        document.verification_method.push(vm_from_proto(method)?);
    }

    document.authentication.clone_from(&p.authentication);
    document.assertion_method.clone_from(&p.assertion_method);
    document
        .capability_invocation
        .clone_from(&p.capability_invocation);
    document.key_agreement.clone_from(&p.key_agreement);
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
        Some(Kind::StringValue(value)) => Ok(Controller::Single(value.clone())),
        Some(Kind::ListValue(list)) => {
            let mut out = Zeroizing::new(Vec::with_capacity(list.values.len()));
            for value in &list.values {
                match value.kind.as_ref() {
                    Some(Kind::StringValue(item)) => out.push(item.clone()),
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
