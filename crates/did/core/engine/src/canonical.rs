// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use identity_core_primitives::algorithm_map::alg_to_did_alg_str;

use crate::core::CoreFormat;
use crate::core::DidCore;
use crate::error::{CanonicalStateViolation, DidCoreError};
use reallyme_codec::cbor::{decode_dag_cbor, encode_dag_cbor, CborValue};
use zeroize::Zeroizing;

include!("generated/canonical_providers_api.rs");

impl Canonical for DidCore {
    fn canonical_cbor(&self) -> Result<Vec<u8>, DidCoreError> {
        encode_core(self, CoreFormat::ProjectionBound)
    }
}

pub(crate) fn encode_core(core: &DidCore, format: CoreFormat) -> Result<Vec<u8>, DidCoreError> {
    let value = did_core_to_cbor(core, format)?;
    encode_dag_cbor(&value)
        .map_err(|_| DidCoreError::InvalidCanonicalState(CanonicalStateViolation::CborEncoding))
}

pub(crate) fn did_core_to_cbor(
    core: &DidCore,
    format: CoreFormat,
) -> Result<CborValue, DidCoreError> {
    use reallyme_codec::cbor::CborValue::{Array, Bytes, Int, Map, String};

    let sequence = i64::try_from(core.sequence).map_err(|_| {
        DidCoreError::InvalidCanonicalState(CanonicalStateViolation::SequenceOutOfRange)
    })?;

    let controller = match (format, core.controller.as_slice()) {
        (CoreFormat::PublicV1, [single]) => String(single.clone()),
        _ => Array(core.controller.iter().cloned().map(String).collect()),
    };
    let mut entries = vec![
        ("id".into(), String(core.id.clone())),
        ("sequence".into(), Int(sequence)),
        ("controller".into(), controller),
        (
            "controllerKeys".into(),
            Array(core.controller_keys.iter().map(vm_to_cbor).collect()),
        ),
        (
            "authenticationKeys".into(),
            Array(core.authentication.iter().cloned().map(String).collect()),
        ),
        (
            "assertionKeys".into(),
            Array(core.assertion.iter().cloned().map(String).collect()),
        ),
        (
            "keyAgreementKeys".into(),
            Array(core.key_agreement.iter().cloned().map(String).collect()),
        ),
        (
            "services".into(),
            Array(
                core.services
                    .iter()
                    .map(service_to_cbor)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
        (
            "updatePolicy".into(),
            update_policy_to_cbor(&core.update_policy)?,
        ),
    ];

    if format == CoreFormat::ProjectionBound {
        entries.push((
            "projectionHash".into(),
            Bytes(core.projection_hash.to_vec()),
        ));
    }
    if let Some(prev) = &core.prev {
        entries.push(("prev".into(), String(prev.clone())));
    }

    if let Some(nonce) = &core.nonce {
        entries.push(("nonce".into(), Bytes(nonce.clone())));
    }

    Ok(Map(entries))
}

use crate::core::{CanonicalService, CoreVerificationMethod, UpdatePolicy};

fn vm_to_cbor(vm: &CoreVerificationMethod) -> reallyme_codec::cbor::CborValue {
    use reallyme_codec::cbor::CborValue::{Map, String};

    Map(vec![
        ("id".into(), String(vm.id.clone())),
        ("type".into(), String(vm.vm_type.clone())),
        (
            "algorithm".into(),
            String(alg_to_did_alg_str(vm.algorithm).into()),
        ),
        (
            "publicKeyMultibase".into(),
            String(vm.public_key_multibase.clone()),
        ),
    ])
}

fn service_to_cbor(svc: &CanonicalService) -> Result<CborValue, DidCoreError> {
    use reallyme_codec::cbor::CborValue::{Map, String};

    // The Codec value owns zeroizing buffers and deliberately does not support
    // implicit cloning. Canonical encoding is bounded; wipe the temporary
    // bytes after decoding an independently owned value for this outer map.
    let encoded =
        Zeroizing::new(encode_dag_cbor(svc.service_endpoint.as_ref()).map_err(|_| {
            DidCoreError::InvalidCanonicalState(CanonicalStateViolation::CborEncoding)
        })?);
    let endpoint = decode_dag_cbor(&encoded)
        .map_err(|_| DidCoreError::InvalidCanonicalState(CanonicalStateViolation::CborEncoding))?;
    Ok(Map(vec![
        ("id".into(), String(svc.id.clone())),
        ("type".into(), String(svc.service_type.clone())),
        ("serviceEndpoint".into(), endpoint),
    ]))
}

include!("generated/canonical_operations_api.rs");

fn update_policy_to_cbor_impl(
    p: &UpdatePolicy,
) -> Result<reallyme_codec::cbor::CborValue, DidCoreError> {
    use reallyme_codec::cbor::CborValue::{Array, Int, Map, String};

    let mut entries = vec![(
        "allowedVerificationMethods".into(),
        Array(
            p.allowed_verification_methods
                .iter()
                .cloned()
                .map(String)
                .collect(),
        ),
    )];

    if let Some(threshold) = p.threshold {
        let threshold = i64::try_from(threshold).map_err(|_| {
            DidCoreError::InvalidCanonicalState(CanonicalStateViolation::ThresholdOutOfRange)
        })?;
        entries.push(("threshold".into(), Int(threshold)));
    }

    Ok(Map(entries))
}

use reallyme_ssi_proto::generated::legacy_json::__buffa::oneof::legacy_json_value::Kind as EndpointKind;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

const MAX_ENDPOINT_NODES: usize = 16_384;

fn normalize_json_value_impl(v: &LegacyJsonValue) -> Result<LegacyJsonValue, DidCoreError> {
    if !v.is_well_formed(MAX_ENDPOINT_DEPTH, MAX_ENDPOINT_NODES) {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::UnsupportedCborValue,
        ));
    }
    let mut normalized = v.clone();
    sort_endpoint(&mut normalized);
    Ok(normalized)
}

// Object order and the two protobuf encodings of positive integers do not
// distinguish JSON values. Preserve array order and floating-point types.
fn sort_endpoint(value: &mut LegacyJsonValue) {
    match value.kind.as_mut() {
        Some(EndpointKind::SignedValue(n)) => {
            if let Ok(unsigned) = u64::try_from(*n) {
                value.kind = Some(EndpointKind::UnsignedValue(unsigned));
            }
        }
        Some(EndpointKind::ArrayValue(array)) => {
            for item in &mut array.values {
                sort_endpoint(item);
            }
        }
        Some(EndpointKind::ObjectValue(object)) => {
            // Keep sensitive members in wiping storage while sorting references.
            let mut ordered: Vec<_> = object.members.iter().collect();
            ordered.sort_unstable_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
            object.members = ordered.into_iter().cloned().collect();
            for member in &mut object.members {
                if let Some(child) = member.value.as_option_mut() {
                    sort_endpoint(child);
                }
            }
        }
        _ => {}
    }
}

fn json_to_cbor_value_impl(value: &LegacyJsonValue) -> Result<CborValue, DidCoreError> {
    project_endpoint_cbor(&normalize_json_value(value)?)
}

fn project_endpoint_cbor(value: &LegacyJsonValue) -> Result<CborValue, DidCoreError> {
    let invalid =
        || DidCoreError::InvalidCanonicalState(CanonicalStateViolation::UnsupportedCborValue);
    let number =
        || DidCoreError::InvalidCanonicalState(CanonicalStateViolation::ServiceEndpointNumber);
    let allocation = || DidCoreError::InvalidCanonicalState(CanonicalStateViolation::CborEncoding);
    match value.kind.as_ref().ok_or_else(invalid)? {
        EndpointKind::NullValue(true) => Ok(CborValue::Null),
        EndpointKind::NullValue(false) => Err(invalid()),
        EndpointKind::BooleanValue(v) => Ok(CborValue::Bool(*v)),
        EndpointKind::SignedValue(n) => Ok(CborValue::Int(*n)),
        EndpointKind::UnsignedValue(n) => {
            i64::try_from(*n).map(CborValue::Int).map_err(|_| number())
        }
        EndpointKind::RealValue(_) => Err(number()),
        EndpointKind::StringValue(text) => Ok(CborValue::String(text.as_str().to_owned())),
        EndpointKind::ArrayValue(array) => {
            let mut out = Vec::new();
            out.try_reserve_exact(array.values.len())
                .map_err(|_| allocation())?;
            for item in &array.values {
                out.push(project_endpoint_cbor(item)?);
            }
            Ok(CborValue::Array(out))
        }
        EndpointKind::ObjectValue(object) => {
            let mut out = Vec::new();
            out.try_reserve_exact(object.members.len())
                .map_err(|_| allocation())?;
            for member in &object.members {
                let child = member.value.as_option().ok_or_else(invalid)?;
                out.push((
                    member.name.as_str().to_owned(),
                    project_endpoint_cbor(child)?,
                ));
            }
            Ok(CborValue::Map(out))
        }
    }
}

fn cbor_to_json_value_impl(value: &CborValue) -> Result<LegacyJsonValue, DidCoreError> {
    let mut projection = endpoint_projection(value, MAX_ENDPOINT_DEPTH)?;
    sort_endpoint(&mut projection);
    Ok(projection)
}

// Match the maximum JSON nesting accepted by the DID parser.
const MAX_ENDPOINT_DEPTH: u8 = 32;

fn endpoint_projection(value: &CborValue, remaining: u8) -> Result<LegacyJsonValue, DidCoreError> {
    use reallyme_ssi_proto::generated::legacy_json::{
        __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonMember,
        LegacyJsonObject,
    };
    let invalid =
        || DidCoreError::InvalidCanonicalState(CanonicalStateViolation::UnsupportedCborValue);
    let kind = match value {
        CborValue::Null => Kind::NullValue(true),
        CborValue::Bool(v) => Kind::BooleanValue(*v),
        CborValue::Int(v) => Kind::SignedValue(*v),
        CborValue::String(v) => Kind::StringValue(v.as_str().into()),
        CborValue::Array(items) => {
            let child_depth = remaining.checked_sub(1).ok_or_else(invalid)?;
            let mut values = Vec::new();
            values
                .try_reserve_exact(items.len())
                .map_err(|_| invalid())?;
            for item in items {
                values.push(endpoint_projection(item, child_depth)?);
            }
            Kind::ArrayValue(Box::new(LegacyJsonArray::default().with_values(values)))
        }
        CborValue::Map(entries) => {
            let child_depth = remaining.checked_sub(1).ok_or_else(invalid)?;
            let mut members = Vec::new();
            members
                .try_reserve_exact(entries.len())
                .map_err(|_| invalid())?;
            let mut names = std::collections::BTreeSet::new();
            for (key, item) in entries {
                // A repeated key would let two signed maps project identically.
                if !names.insert(key.as_str()) {
                    return Err(invalid());
                }
                members.push(
                    LegacyJsonMember::default()
                        .with_name(key.as_str())
                        .with_value(endpoint_projection(item, child_depth)?),
                );
            }
            Kind::ObjectValue(Box::new(LegacyJsonObject::default().with_members(members)))
        }
        // Projecting bytes as integers would collide with a genuine CBOR array.
        _ => return Err(invalid()),
    };
    Ok(LegacyJsonValue::default().with_kind(kind))
}
