// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::json::GuardedJsonMessage;
use reallyme_codec::json::{decode, CodecErrorReason as CodecReason, CodecJsonLimits};
use reallyme_ssi_proto::generated::legacy_json::__buffa::oneof::legacy_json_value::Kind;
pub(crate) use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue as StrictValue;
use reallyme_ssi_proto::{
    generated::{
        legacy_json::{LegacyJsonArray, LegacyJsonMember, LegacyJsonObject},
        legacy_registration::{LegacyServiceReferenceIdentifier, ServiceRegistrationStatus},
    },
    GuardedJsonString,
};
use zeroize::Zeroizing;

use crate::{RegistrationError, RegistrationErrorReason};

pub(crate) const MAX_JSON_BYTES: usize = 4 * 1_024 * 1_024;
pub(crate) const MAX_JSON_DEPTH: usize = 24;
pub(crate) const MAX_JSON_ITEMS: usize = 1_024;
pub(crate) const MAX_JSON_MEMBERS: usize = 256;
pub(crate) const MAX_JSON_STRING_BYTES: usize = 16_384;

fn resource_limit() -> RegistrationError {
    RegistrationError::from_reason(RegistrationErrorReason::ResourceLimitExceeded)
}

fn decode_error(reason: CodecReason) -> RegistrationError {
    match reason {
        CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY => {
            RegistrationError::from_reason(RegistrationErrorReason::DuplicateJsonMember)
        }
        CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ALLOCATION_FAILURE => {
            RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
        }
        CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT => resource_limit(),
        _ => RegistrationError::from_reason(RegistrationErrorReason::InvalidJson),
    }
}

// Codec already limits depth, string bytes, array width and duplicate names.
// Registration restricts objects further and forbids embedded NULs in both
// member names and string values.
fn validate_registration_value(value: &StrictValue) -> Result<(), RegistrationError> {
    match value.kind.as_ref() {
        Some(Kind::ObjectValue(object)) => {
            if object.members.len() > MAX_JSON_MEMBERS {
                return Err(resource_limit());
            }
            for member in &object.members {
                if member.name.as_str().contains('\0') {
                    return Err(resource_limit());
                }
                validate_registration_value(&member.value)?;
            }
        }
        Some(Kind::ArrayValue(array)) => {
            for item in &array.values {
                validate_registration_value(item)?;
            }
        }
        Some(Kind::StringValue(text)) if text.as_str().contains('\0') => {
            return Err(resource_limit())
        }
        None => {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidJson,
            ))
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn take_array(
    value: &mut StrictValue,
) -> Result<Option<Vec<StrictValue>>, RegistrationError> {
    let Some(Kind::ArrayValue(array)) = value.kind.as_mut() else {
        return Ok(None);
    };
    let mut values = Vec::new();
    values.try_reserve_exact(array.values.len()).map_err(|_| {
        RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
    })?;
    values.extend(core::mem::take(&mut array.values));
    Ok(Some(values))
}

pub(crate) fn take_string(value: &mut StrictValue) -> Option<String> {
    match &value.kind.take()? {
        Kind::StringValue(text) => Some(text.as_str().to_owned()),
        _ => None,
    }
}

pub(crate) fn invalid_segment(value: &StrictValue) -> bool {
    !matches!(
        value.kind.as_ref(),
        Some(Kind::NullValue(_) | Kind::StringValue(_) | Kind::UnsignedValue(_))
    )
}

pub(crate) fn parse_strict(input: &[u8]) -> Result<StrictValue, RegistrationError> {
    if input.is_empty() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::EmptyInput,
        ));
    }
    if input.len() > MAX_JSON_BYTES {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InputTooLarge,
        ));
    }
    let size = |limit| u64::try_from(limit).map_err(|_| resource_limit());
    let limits = CodecJsonLimits::default()
        .with_input_bytes(size(MAX_JSON_BYTES)?)
        .with_total_string_bytes(size(MAX_JSON_BYTES)?)
        .with_string_bytes(size(MAX_JSON_STRING_BYTES)?)
        .with_nesting_depth(size(MAX_JSON_DEPTH)?)
        .with_container_entries(size(MAX_JSON_ITEMS)?)
        .with_nodes(1_048_576)
        .with_work_bytes(268_435_456);
    let decoded = decode(input, Some(&limits)).map_err(|error| decode_error(error.reason()))?;
    let guarded = StrictValue::try_from(&decoded).map_err(decode_error)?;
    validate_registration_value(&guarded)?;
    Ok(guarded)
}

/// Project only closed, descriptor-generated records from the validated graph.
pub(crate) fn deserialize_strict<T>(input: &[u8]) -> Result<T, RegistrationError>
where
    T: for<'a> TryFrom<&'a StrictValue, Error = RegistrationError>,
{
    T::try_from(&parse_strict(input)?)
}

pub(crate) fn project_array<'a, T>(value: &'a StrictValue) -> Result<Vec<T>, RegistrationError>
where
    T: TryFrom<&'a StrictValue, Error = RegistrationError>,
{
    let entries = value
        .as_array()
        .ok_or_else(|| RegistrationError::from_reason(RegistrationErrorReason::InvalidField))?;
    let mut output = Vec::new();
    output.try_reserve_exact(entries.len()).map_err(|_| {
        RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
    })?;
    for entry in entries {
        output.push(T::try_from(entry)?);
    }
    Ok(output)
}

pub(crate) fn require_boolean(value: &StrictValue) -> Result<(), RegistrationError> {
    match value.kind.as_ref() {
        Some(Kind::BooleanValue(_)) => Ok(()),
        _ => Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        )),
    }
}

pub(crate) trait RegistrationProjection {
    fn project(&self) -> Result<StrictValue, RegistrationError>;
}

fn capacity() -> RegistrationError {
    RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
}

fn invalid_projection() -> RegistrationError {
    RegistrationError::from_reason(RegistrationErrorReason::SerializationFailed)
}

pub(crate) fn record(size: usize) -> Result<LegacyJsonObject, RegistrationError> {
    if size > MAX_JSON_MEMBERS {
        return Err(resource_limit());
    }
    let mut object = LegacyJsonObject::default();
    object
        .members
        .try_reserve_exact(size)
        .map_err(|_| capacity())?;
    Ok(object)
}

pub(crate) fn append(object: &mut LegacyJsonObject, name: &str, value: StrictValue) {
    object.members.push(
        LegacyJsonMember::default()
            .with_name(name.to_owned())
            .with_value(value),
    );
}

pub(crate) fn complete(object: LegacyJsonObject) -> StrictValue {
    StrictValue::default().with_kind(Kind::ObjectValue(Box::new(object)))
}

pub(crate) fn lifecycle(
    status: ServiceRegistrationStatus,
) -> Result<StrictValue, RegistrationError> {
    status
        .legacy_json_name()
        .ok_or_else(invalid_projection)?
        .project()
}

impl RegistrationProjection for StrictValue {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        Ok(self.clone())
    }
}

impl RegistrationProjection for bool {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        Ok(StrictValue::default().with_kind(Kind::BooleanValue(*self)))
    }
}

impl RegistrationProjection for str {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        Ok(StrictValue::default().with_kind(Kind::StringValue(self.into())))
    }
}

impl RegistrationProjection for GuardedJsonString {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        self.as_str().project()
    }
}

impl<T: RegistrationProjection> RegistrationProjection for Vec<T> {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        if self.len() > MAX_JSON_ITEMS {
            return Err(resource_limit());
        }
        let mut array = LegacyJsonArray::default();
        array
            .values
            .try_reserve_exact(self.len())
            .map_err(|_| capacity())?;
        for item in self {
            array.values.push(item.project()?);
        }
        Ok(StrictValue::default().with_kind(Kind::ArrayValue(Box::new(array))))
    }
}

impl RegistrationProjection for std::collections::BTreeMap<GuardedJsonString, StrictValue> {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        let mut object = record(self.len())?;
        for (key, value) in self {
            append(&mut object, key.as_str(), value.project()?);
        }
        Ok(complete(object))
    }
}

impl RegistrationProjection for LegacyServiceReferenceIdentifier {
    fn project(&self) -> Result<StrictValue, RegistrationError> {
        // The identifier oneof owns its external string-or-list shape.
        let bytes = self
            .guarded_json_bytes(MAX_JSON_BYTES)
            .map_err(|_| invalid_projection())?;
        parse_strict(&bytes)
    }
}

pub(crate) fn canonical_projected<T: RegistrationProjection + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, RegistrationError> {
    canonical_json(&value.project()?)
}

pub(crate) fn canonical_json<T: GuardedJsonMessage>(
    value: &T,
) -> Result<Vec<u8>, RegistrationError> {
    let encoded = value
        .guarded_json_bytes(MAX_JSON_BYTES)
        .map_err(|_| invalid_projection())?;
    canonical_bytes(&encoded)
}

pub(crate) fn canonical_bytes(encoded: &[u8]) -> Result<Vec<u8>, RegistrationError> {
    let text = core::str::from_utf8(encoded).map_err(|_| invalid_projection())?;
    let mut canonical = Zeroizing::new(
        reallyme_codec::jcs::canonicalize_json_text(text).map_err(|_| invalid_projection())?,
    );
    Ok(core::mem::take(&mut *canonical).into_bytes())
}
