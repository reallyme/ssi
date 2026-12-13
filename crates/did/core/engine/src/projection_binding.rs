// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical commitment for DID Document fields projected outside `DidCore`.

use buffa_types::sensitive::{__buffa::oneof::value::Kind, Value};
use reallyme_codec::cbor::{encode_dag_cbor, CborValue};
use reallyme_crypto::sha2::digest as sha2_256_digest;
use reallyme_did_types::DomainVerification;
use reallyme_ssi_proto::generated::legacy_did_projection::{
    LegacyDidProjectionBinding, LegacyProjectionDns, LegacyProjectionDomain,
    LegacyProjectionWellKnown,
};
use zeroize::Zeroizing;

use crate::error::{CanonicalStateViolation, DidCoreError};

/// Borrowed fields that are published in a did:me document but are not
/// otherwise represented directly in the canonical core.
pub struct ProjectionBinding<'a> {
    /// JSON-LD contexts in published order.
    pub context: &'a [String],
    /// Additional subject identifiers.
    pub also_known_as: &'a [String],
    /// Hardware protection assertion.
    pub hardware_bound: Option<bool>,
    /// Biometric protection assertion.
    pub biometric_protected: Option<bool>,
    /// User-verification method label.
    pub user_verification_method: Option<&'a str>,
    /// Device model label.
    pub device_model: Option<&'a str>,
    /// Ordered prior core identifiers.
    pub key_history: &'a [String],
    /// Domain-control assertions.
    pub domain_verification: &'a [DomainVerification],
    /// EUDI level-of-assurance profile.
    pub eudi_level_of_assurance: Option<&'a str>,
    /// EUDI schema version.
    pub eudi_schema_version: Option<&'a str>,
}

/// Hash the canonical projection fields committed into the signed core.
pub fn projection_binding_hash(binding: &ProjectionBinding<'_>) -> Result<[u8; 32], DidCoreError> {
    // Serialize the generated schema's field names and presence rules into
    // guarded text. This projection only contains text, booleans and
    // containers, so the JSON tree is a lossless bridge to canonical DAG-CBOR.
    const MAX_PROJECTION_JSON_BYTES: usize = 1_048_576;
    let mut json = Zeroizing::new(vec![0_u8; MAX_PROJECTION_JSON_BYTES]);
    let mut writer = std::io::Cursor::new(json.as_mut_slice());
    serde_json::to_writer(&mut writer, &projection_to_proto(binding))
        .map_err(|_| encoding_error())?;
    let length = usize::try_from(writer.position()).map_err(|_| encoding_error())?;
    json.truncate(length);
    let projected: Value = serde_json::from_slice(&json).map_err(|_| encoding_error())?;
    let encoded = Zeroizing::new(
        encode_dag_cbor(&projection_value_to_cbor(&projected)?).map_err(|_| encoding_error())?,
    );
    Ok(sha2_256_digest(encoded.as_slice()).into_bytes())
}

fn projection_to_proto(binding: &ProjectionBinding<'_>) -> LegacyDidProjectionBinding {
    let mut wire = LegacyDidProjectionBinding::default();
    wire.context = binding.context.iter().cloned().map(Into::into).collect();
    wire.also_known_as = binding
        .also_known_as
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    wire.key_history = binding
        .key_history
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    wire.domain_verification = binding
        .domain_verification
        .iter()
        .map(domain_to_proto)
        .collect();
    wire.hardware_bound = binding.hardware_bound;
    wire.biometric_protected = binding.biometric_protected;
    wire.user_verification_method = binding
        .user_verification_method
        .map(|text| text.to_owned().into());
    wire.device_model = binding.device_model.map(|text| text.to_owned().into());
    wire.eudi_level_of_assurance = binding
        .eudi_level_of_assurance
        .map(|text| text.to_owned().into());
    wire.eudi_schema_version = binding
        .eudi_schema_version
        .map(|text| text.to_owned().into());
    wire
}

fn domain_to_proto(verification: &DomainVerification) -> LegacyProjectionDomain {
    let mut wire = LegacyProjectionDomain::default()
        .with_type(verification.verification_type.clone())
        .with_method(verification.method.clone())
        .with_domain(verification.domain.clone());
    if let Some(dns) = &verification.dns {
        wire = wire.with_dns(
            LegacyProjectionDns::default()
                .with_record_name(dns.record_name.clone())
                .with_txt_value(dns.txt_value.clone()),
        );
    }
    if let Some(wellknown) = &verification.wellknown {
        wire = wire.with_wellknown(
            LegacyProjectionWellKnown::default()
                .with_uri(wellknown.uri.clone())
                .with_content(wellknown.content.clone()),
        );
    }
    wire
}

fn projection_value_to_cbor(value: &Value) -> Result<CborValue, DidCoreError> {
    match &value.kind {
        Some(Kind::StringValue(text)) => Ok(CborValue::String(text.as_ref().to_owned())),
        Some(Kind::BoolValue(value)) => Ok(CborValue::Bool(*value)),
        Some(Kind::ListValue(list)) => list
            .values
            .iter()
            .map(projection_value_to_cbor)
            .collect::<Result<_, _>>()
            .map(CborValue::Array),
        Some(Kind::StructValue(object)) => object
            .fields
            .iter()
            .map(|(key, value)| Ok((key.as_ref().to_owned(), projection_value_to_cbor(value)?)))
            .collect::<Result<_, _>>()
            .map(CborValue::Map),
        Some(Kind::NullValue(_) | Kind::NumberValue(_)) | None => Err(encoding_error()),
    }
}

const fn encoding_error() -> DidCoreError {
    DidCoreError::InvalidCanonicalState(CanonicalStateViolation::CborEncoding)
}
