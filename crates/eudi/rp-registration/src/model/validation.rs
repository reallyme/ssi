// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use url::Url;
use zeroize::Zeroizing;

use super::payload::{CredentialMetadata, DcSdJwtMetadata, MsoMdocMetadata, PolicyReference};
use super::raw::RawPolicy;
use super::{BoundedText, WrpEntitlement};
use crate::json::{parse_strict, StrictValue};
use crate::{RegistrationError, RegistrationErrorReason};

const MAX_URI_BYTES: usize = 4_096;
const MAX_COLLECTION_ITEMS: usize = 128;
pub(super) const MAX_SERVICE_DEPTH: usize = 4;
const MAX_CERTIFICATE_HISTORY_BYTES: usize = 131_072;

pub(super) fn validate_metadata(
    meta: BTreeMap<reallyme_ssi_proto::GuardedJsonString, StrictValue>,
) -> Result<CredentialMetadata, RegistrationError> {
    validate_metadata_cardinality(meta, true)
}

pub(super) fn validate_v1_6_metadata(
    meta: BTreeMap<reallyme_ssi_proto::GuardedJsonString, StrictValue>,
) -> Result<CredentialMetadata, RegistrationError> {
    validate_metadata_cardinality(meta, false)
}

fn validate_metadata_cardinality(
    mut meta: BTreeMap<reallyme_ssi_proto::GuardedJsonString, StrictValue>,
    require_vct_value: bool,
) -> Result<CredentialMetadata, RegistrationError> {
    if meta.len() != 1 {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    }
    if let Some(mut value) = meta.remove("vct_values") {
        let Some(values) = value.take_array() else {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            ));
        };
        let values = values.into_iter().map(|mut value| {
            let Some(text) = value.take_string() else {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::InvalidField,
                ));
            };
            BoundedText::try_from_owned(text)
        });
        return validate_sd_jwt_metadata(values, require_vct_value);
    }
    if let Some(mut value) = meta.remove("doctype_value") {
        let Some(value) = value.take_string() else {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            ));
        };
        return Ok(CredentialMetadata::MsoMdoc(MsoMdocMetadata {
            doctype_value: BoundedText::try_from_owned(value)?,
        }));
    }
    Err(RegistrationError::from_reason(
        RegistrationErrorReason::InvalidField,
    ))
}

pub(super) fn validate_sd_jwt_metadata(
    values: impl ExactSizeIterator<Item = Result<BoundedText, RegistrationError>>,
    require_nonempty: bool,
) -> Result<CredentialMetadata, RegistrationError> {
    validate_item_count(values.len(), require_nonempty)?;
    let mut vct_values = Vec::new();
    vct_values.try_reserve_exact(values.len()).map_err(|_| {
        RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
    })?;
    for value in values {
        vct_values.push(value?);
    }
    Ok(CredentialMetadata::DcSdJwt(DcSdJwtMetadata { vct_values }))
}

pub(super) fn validate_claim_path(path: &str) -> Result<(), RegistrationError> {
    let mut value = parse_strict(path.as_bytes())?;
    let Some(segments) = value.take_array() else {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidClaimPath,
        ));
    };
    if segments.is_empty() || segments.len() > 32 {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidClaimPath,
        ));
    }
    if segments.iter().any(|segment| match segment {
        StrictValue::Null | StrictValue::String(_) => false,
        StrictValue::Number(number) => number.as_u64().is_none(),
        _ => true,
    }) {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidClaimPath,
        ));
    }
    Ok(())
}

pub(super) fn validate_policies(
    values: Vec<RawPolicy>,
) -> Result<Vec<PolicyReference>, RegistrationError> {
    values
        .into_iter()
        .map(|mut value| {
            Ok(PolicyReference {
                policy_uri: uri_text_owned(core::mem::take(&mut value.policy_uri))?,
                kind: BoundedText::try_from_owned(core::mem::take(&mut value.kind))?,
            })
        })
        .collect()
}

pub(super) fn texts<T: Into<Zeroizing<String>>>(
    values: Vec<T>,
) -> Result<Vec<BoundedText>, RegistrationError> {
    values
        .into_iter()
        .map(BoundedText::try_from_owned)
        .collect()
}

pub(super) fn validate_entitlements<T: Into<Zeroizing<String>>>(
    values: Vec<T>,
) -> Result<Vec<WrpEntitlement>, RegistrationError> {
    let mut entitlements = Vec::new();
    entitlements
        .try_reserve_exact(values.len())
        .map_err(|_error| {
            RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
        })?;
    for value in values {
        let value = value.into();
        let entitlement = WrpEntitlement::parse(&value)?;
        if entitlements.contains(&entitlement) {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            ));
        }
        entitlements.push(entitlement);
    }
    Ok(entitlements)
}

pub(super) fn uri_text_owned(
    value: impl Into<Zeroizing<String>>,
) -> Result<BoundedText, RegistrationError> {
    let mut value = value.into();
    super::validate_text::validate_text(&value, MAX_URI_BYTES)?;
    let parsed = Url::parse(&value)
        .map_err(|_error| RegistrationError::from_reason(RegistrationErrorReason::InvalidUri))?;
    let invalid_uri =
        parsed.cannot_be_a_base() || parsed.host_str().is_none() || parsed.fragment().is_some();
    let _parsed_serialization = Zeroizing::new(String::from(parsed));
    if invalid_uri {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidUri,
        ));
    }
    Ok(BoundedText(core::mem::take(&mut *value)))
}

pub(super) fn absolute_uri_text_owned(
    value: impl Into<Zeroizing<String>>,
) -> Result<BoundedText, RegistrationError> {
    let mut value = value.into();
    super::validate_text::validate_text(&value, MAX_URI_BYTES)?;
    let parsed = Url::parse(&value)
        .map_err(|_error| RegistrationError::from_reason(RegistrationErrorReason::InvalidUri))?;
    let invalid_uri = parsed.fragment().is_some();
    let _parsed_serialization = Zeroizing::new(String::from(parsed));
    if invalid_uri {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidUri,
        ));
    }
    Ok(BoundedText(core::mem::take(&mut *value)))
}

pub(super) fn validate_certificate_history(
    value: impl Into<Zeroizing<String>>,
) -> Result<BoundedText, RegistrationError> {
    let mut value = value.into();
    if value.len() > MAX_CERTIFICATE_HISTORY_BYTES || value.is_empty() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::ResourceLimitExceeded,
        ));
    }
    Ok(BoundedText(core::mem::take(&mut *value)))
}

pub(super) fn validate_items<T>(
    values: &[T],
    require_nonempty: bool,
) -> Result<(), RegistrationError> {
    validate_item_count(values.len(), require_nonempty)
}

pub(super) fn validate_item_count(
    count: usize,
    require_nonempty: bool,
) -> Result<(), RegistrationError> {
    if (require_nonempty && count == 0) || count > MAX_COLLECTION_ITEMS {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::ResourceLimitExceeded,
        ));
    }
    Ok(())
}
