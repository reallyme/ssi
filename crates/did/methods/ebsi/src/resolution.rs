// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Historical-selection invariants for injected EBSI registry resolution.

use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{parse_did_ebsi, DidEbsiDocument, DidEbsiError, DidEbsiErrorReason};

const MAX_SELECTOR_BYTES: usize = 4096;
const MAX_METADATA_BYTES: usize = 1024;

include!("generated/resolution_api.rs");

include!("generated/resolution_methods_api.rs");

impl DidEbsiResolveRequest {
    fn validate_impl(&self) -> Result<(), DidEbsiError> {
        parse_did_ebsi(&self.did)?;
        if self.version_id.is_some() && self.version_time.is_some() {
            return Err(error(DidEbsiErrorReason::InvalidVersionSelector));
        }
        if self
            .version_id
            .as_deref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_SELECTOR_BYTES)
        {
            return Err(error(DidEbsiErrorReason::InvalidVersionSelector));
        }
        if self.version_time.as_deref().is_some_and(|value| {
            value.is_empty()
                || value.len() > MAX_SELECTOR_BYTES
                || OffsetDateTime::parse(value, &Rfc3339).is_err()
        }) {
            return Err(error(DidEbsiErrorReason::InvalidVersionSelector));
        }
        Ok(())
    }
}

impl core::fmt::Debug for DidEbsiResolveRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidEbsiResolveRequest(<redacted>)")
    }
}

impl Zeroize for DidEbsiResolveRequest {
    fn zeroize(&mut self) {
        self.did.zeroize();
        self.version_id.zeroize();
        self.version_time.zeroize();
        self.minimum_version_sequence = None;
    }
}

impl Drop for DidEbsiResolveRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidEbsiResolveRequest {}

include!("generated/resolution_models_api.rs");

impl core::fmt::Debug for DidEbsiRegistryMetadata {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidEbsiRegistryMetadata(<redacted>)")
    }
}

impl Zeroize for DidEbsiRegistryMetadata {
    fn zeroize(&mut self) {
        self.version_id.zeroize();
        self.version_sequence = 0;
        self.previous_version_id.zeroize();
        self.valid_from.zeroize();
        self.valid_until.zeroize();
    }
}

impl Drop for DidEbsiRegistryMetadata {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidEbsiRegistryMetadata {}

impl core::fmt::Debug for DidEbsiResolution {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidEbsiResolution(<redacted>)")
    }
}

impl Zeroize for DidEbsiResolution {
    fn zeroize(&mut self) {
        self.document = None;
        self.registry_metadata = None;
        self.retrieved_at.zeroize();
        self.resolver.zeroize();
        self.assurance_achieved = None;
    }
}

impl Drop for DidEbsiResolution {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidEbsiResolution {}

include!("generated/resolution_operations_api.rs");

fn validate_did_ebsi_resolution_impl(
    request: &DidEbsiResolveRequest,
    result: &DidEbsiResolution,
) -> Result<(), DidEbsiError> {
    request.validate()?;
    if !optional_timestamp_is_valid(result.retrieved_at.as_deref())
        || !optional_metadata_is_valid(result.resolver.as_deref())
    {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    match result.status {
        DidEbsiResolutionStatus::Absent => {
            if result.document.is_some() || result.registry_metadata.is_some() {
                return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
            }
            if (request.version_id.is_some()
                || request.version_time.is_some()
                || request.minimum_version_sequence.is_some())
                && result.assurance_achieved != Some(DidEbsiResolutionAssurance::ChainVerified)
            {
                return Err(error(DidEbsiErrorReason::HistoricalVersionMismatch));
            }
            Ok(())
        }
        DidEbsiResolutionStatus::Active | DidEbsiResolutionStatus::Deactivated => {
            validate_present(request, result)
        }
    }
}

fn optional_timestamp_is_valid(value: Option<&str>) -> bool {
    value.is_none_or(|value| {
        !value.is_empty()
            && value.len() <= MAX_METADATA_BYTES
            && OffsetDateTime::parse(value, &Rfc3339).is_ok()
    })
}

fn optional_metadata_is_valid(value: Option<&str>) -> bool {
    value.is_none_or(|value| !value.is_empty() && value.len() <= MAX_METADATA_BYTES)
}

fn validate_present(
    request: &DidEbsiResolveRequest,
    result: &DidEbsiResolution,
) -> Result<(), DidEbsiError> {
    let document = result
        .document
        .as_ref()
        .ok_or(error(DidEbsiErrorReason::ResolutionResultInvalid))?;
    let metadata = result
        .registry_metadata
        .as_ref()
        .ok_or(error(DidEbsiErrorReason::ResolutionResultInvalid))?;
    if document.id() != Some(request.did.as_str())
        || metadata.version_id.is_empty()
        || metadata.version_id.len() > MAX_SELECTOR_BYTES
        || metadata.version_sequence == 0
        || metadata
            .previous_version_id
            .as_deref()
            .is_some_and(|value| {
                value.is_empty() || value.len() > MAX_SELECTOR_BYTES || value == metadata.version_id
            })
    {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    let document_is_deactivated = document.is_effectively_deactivated();
    if matches!(result.status, DidEbsiResolutionStatus::Deactivated) != document_is_deactivated {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    let requires_chain_assurance = request.version_id.is_some()
        || request.version_time.is_some()
        || request.minimum_version_sequence.is_some();
    if requires_chain_assurance
        && result.assurance_achieved != Some(DidEbsiResolutionAssurance::ChainVerified)
    {
        return Err(error(DidEbsiErrorReason::HistoricalVersionMismatch));
    }
    if !requires_chain_assurance && result.assurance_achieved.is_none() {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    if (metadata.version_sequence == 1 && metadata.previous_version_id.is_some())
        || (metadata.version_sequence > 1 && metadata.previous_version_id.is_none())
    {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    if request
        .minimum_version_sequence
        .is_some_and(|minimum| metadata.version_sequence < minimum)
    {
        return Err(error(DidEbsiErrorReason::RollbackDetected));
    }
    if request
        .version_id
        .as_ref()
        .is_some_and(|selected| selected != &metadata.version_id)
    {
        return Err(error(DidEbsiErrorReason::HistoricalVersionMismatch));
    }
    let valid_from = parse_timestamp(&metadata.valid_from)?;
    let valid_until = metadata
        .valid_until
        .as_deref()
        .map(parse_timestamp)
        .transpose()?;
    if valid_until.is_some_and(|end| end <= valid_from) {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    if request.version_id.is_none()
        && request.version_time.is_none()
        && metadata.valid_until.is_some()
    {
        return Err(error(DidEbsiErrorReason::HistoricalVersionMismatch));
    }
    if let Some(selected) = request.version_time.as_deref() {
        let selected = parse_timestamp(selected)?;
        if selected < valid_from || valid_until.is_some_and(|end| selected >= end) {
            return Err(error(DidEbsiErrorReason::HistoricalVersionMismatch));
        }
    }
    Ok(())
}

fn parse_timestamp(value: &str) -> Result<OffsetDateTime, DidEbsiError> {
    if value.is_empty() || value.len() > MAX_SELECTOR_BYTES {
        return Err(error(DidEbsiErrorReason::ResolutionResultInvalid));
    }
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| error(DidEbsiErrorReason::ResolutionResultInvalid))
}

const fn error(reason: DidEbsiErrorReason) -> DidEbsiError {
    DidEbsiError::new(reason)
}

#[cfg(test)]
#[path = "resolution_tests.rs"]
mod tests;
