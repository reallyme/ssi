// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::did::mapping::{
    attestation::attestation_to_proto, data_integrity_proof::di_proof_to_proto,
    domain_verification::domain_to_proto, service::service_to_proto,
    update_policy::policy_to_proto, verification_method::vm_to_proto,
};
use crate::did::DidProtoCodecError;

use buffa::MessageField;
use buffa_types::sensitive::{__buffa::oneof::value::Kind, ListValue, Value};
use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_did_types::{Controller, DIDDocument};
use reallyme_ssi_proto::generated::proto::meid::did::v1::DIDDocument as PbDIDDocument;
use zeroize::Zeroizing;

/// Convert the Rust DID document model into the authoritative did:me protobuf projection.
pub fn json_to_proto(doc: &DIDDocument) -> Result<PbDIDDocument, DidProtoCodecError> {
    let mut out = Zeroizing::new(PbDIDDocument::default());

    out.id = doc.id.clone().into();
    out.context = doc.context.iter().cloned().map(Into::into).collect();
    out.also_known_as = doc.also_known_as.iter().cloned().map(Into::into).collect();
    out.biometric_protected = doc.biometric_protected;
    out.hardware_bound = doc.hardware_bound;
    out.device_model = doc.device_model.clone().unwrap_or_default().into();
    out.user_verification_method = doc
        .user_verification_method
        .clone()
        .unwrap_or_default()
        .into();
    out.sequence = doc.sequence;
    out.prev = doc.prev.clone().map(Into::into);
    out.current_core = doc.current_core.clone().into();
    out.key_history = doc.key_history.iter().cloned().map(Into::into).collect();
    out.eudi_level_of_assurance = doc
        .eudi_level_of_assurance
        .clone()
        .unwrap_or_default()
        .into();
    out.eudi_schema_version = doc.eudi_schema_version.clone().unwrap_or_default().into();
    out.core_cbor = base64url_to_bytes(&doc.core_cbor)
        .map_err(|_| DidProtoCodecError::InvalidBase64Url)?
        .into();
    out.nonce = doc
        .nonce
        .as_deref()
        .map(base64url_to_bytes)
        .transpose()
        .map_err(|_| DidProtoCodecError::InvalidBase64Url)?
        .map(Into::into);
    out.controller = MessageField::some(controller_to_value(&doc.controller)?);

    for method in &doc.verification_method {
        out.verification_method.push(vm_to_proto(method)?);
    }
    out.authentication = doc.authentication.iter().cloned().map(Into::into).collect();
    out.assertion_method = doc
        .assertion_method
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    out.capability_invocation = doc
        .capability_invocation
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    out.key_agreement = doc.key_agreement.iter().cloned().map(Into::into).collect();
    for value in &doc.service {
        out.service.push(service_to_proto(value)?);
    }
    out.update_policy = MessageField::some(policy_to_proto(
        doc.update_policy
            .as_ref()
            .ok_or(DidProtoCodecError::MissingRequiredField)?,
    ));
    for value in &doc.attestations {
        out.attestations.push(attestation_to_proto(value)?);
    }
    out.proof = match doc.data_integrity_proof.as_ref() {
        Some(proof) => MessageField::some(di_proof_to_proto(proof)),
        None => MessageField::none(),
    };
    for value in &doc.domain_verification {
        out.domain_verification.push(domain_to_proto(value)?);
    }

    Ok(core::mem::take(&mut *out))
}

fn controller_to_value(controller: &Controller) -> Result<Value, DidProtoCodecError> {
    match controller {
        Controller::Single(value) => Ok(Value {
            kind: Some(Kind::StringValue(value.clone().into())),
        }),
        Controller::Multiple(values) => Ok(Value {
            kind: Some(Kind::ListValue(Box::new(ListValue {
                values: values
                    .iter()
                    .map(|value| Value {
                        kind: Some(Kind::StringValue(value.clone().into())),
                    })
                    .collect(),
            }))),
        }),
        _ => Err(DidProtoCodecError::InvalidController),
    }
}
