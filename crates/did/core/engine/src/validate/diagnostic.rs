// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::validate_json::JsonBoundaryError;
use reallyme_ssi_proto::generated::legacy_did_validation::LegacyDidValidationIssue;
/// Schema-owned diagnostic categories.
pub use reallyme_ssi_proto::generated::legacy_did_validation::{
    DidValidationCode, DidValidationLocation,
};

include!("generated/diagnostic_models_api.rs");

impl TryFrom<&DidValidationIssue> for LegacyDidValidationIssue {
    type Error = JsonBoundaryError;

    fn try_from(issue: &DidValidationIssue) -> Result<Self, Self::Error> {
        Ok(Self {
            code: issue
                .code
                .legacy_json_name()
                .ok_or_else(JsonBoundaryError::invalid_document)?
                .into(),
            location: issue
                .location
                .legacy_json_name()
                .ok_or_else(JsonBoundaryError::invalid_document)?
                .into(),
            index: issue.index,
        })
    }
}

impl TryFrom<&LegacyDidValidationIssue> for DidValidationIssue {
    type Error = JsonBoundaryError;

    fn try_from(wire: &LegacyDidValidationIssue) -> Result<Self, Self::Error> {
        Ok(Self {
            code: DidValidationCode::from_legacy_json_name(wire.code.as_ref())
                .ok_or_else(JsonBoundaryError::invalid_document)?,
            location: DidValidationLocation::from_legacy_json_name(wire.location.as_ref())
                .ok_or_else(JsonBoundaryError::invalid_document)?,
            index: wire.index,
        })
    }
}

impl TryFrom<&str> for DidValidationIssue {
    type Error = JsonBoundaryError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyDidValidationIssue = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| JsonBoundaryError::invalid_document())?;
        Self::try_from(&wire)
    }
}

include!("generated/diagnostic_methods_api.rs");

impl DidValidationIssue {
    const fn new_impl(code: DidValidationCode, location: DidValidationLocation) -> Self {
        Self {
            code,
            location,
            index: None,
        }
    }

    const fn indexed_impl(
        code: DidValidationCode,
        location: DidValidationLocation,
        index: u32,
    ) -> Self {
        Self {
            code,
            location,
            index: Some(index),
        }
    }
}

use reallyme_ssi_proto::generated::legacy_did_validation::DidValidationSeverity as WireSeverity;

impl From<DidValidationSeverity> for WireSeverity {
    fn from(value: DidValidationSeverity) -> Self {
        match value {
            DidValidationSeverity::Error => Self::DID_VALIDATION_SEVERITY_ERROR,
            DidValidationSeverity::Warning => Self::DID_VALIDATION_SEVERITY_WARNING,
        }
    }
}

impl TryFrom<WireSeverity> for DidValidationSeverity {
    type Error = JsonBoundaryError;

    fn try_from(value: WireSeverity) -> Result<Self, JsonBoundaryError> {
        match value {
            WireSeverity::DID_VALIDATION_SEVERITY_ERROR => Ok(Self::Error),
            WireSeverity::DID_VALIDATION_SEVERITY_WARNING => Ok(Self::Warning),
            _ => Err(JsonBoundaryError::invalid_document()),
        }
    }
}
