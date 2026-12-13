// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_did_validation::LegacyDidValidationIssue;
/// Schema-owned diagnostic categories.
pub use reallyme_ssi_proto::generated::legacy_did_validation::{
    DidValidationCode, DidValidationLocation,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Severity assigned to a DID validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidValidationSeverity {
    /// The DID document is not valid unless this issue is resolved.
    Error,

    /// The DID document may be valid, but validation could not prove an optional external claim.
    Warning,
}

/// Machine-readable DID validation issue.
///
/// The validator deliberately reports stable codes and coarse locations instead
/// of embedding DIDs, CIDs, domains, parser text, or raw credential material in
/// diagnostics. That keeps logs and FFI/JSON responses deterministic and safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidValidationIssue {
    /// Stable reason code for the issue.
    pub code: DidValidationCode,

    /// Stable location category for the issue.
    pub location: DidValidationLocation,

    /// Optional zero-based index for repeated fields.
    pub index: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid DID validation issue")]
enum DiagnosticErrorReason {
    InvalidIssue,
}

impl Serialize for DidValidationIssue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyDidValidationIssue {
            code: self
                .code
                .legacy_json_name()
                .ok_or_else(|| serde::ser::Error::custom(DiagnosticErrorReason::InvalidIssue))?
                .into(),
            location: self
                .location
                .legacy_json_name()
                .ok_or_else(|| serde::ser::Error::custom(DiagnosticErrorReason::InvalidIssue))?
                .into(),
            index: self.index,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DidValidationIssue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyDidValidationIssue::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(DiagnosticErrorReason::InvalidIssue))?;
        Ok(Self {
            code: DidValidationCode::from_legacy_json_name(wire.code.as_ref())
                .ok_or_else(|| de::Error::custom(DiagnosticErrorReason::InvalidIssue))?,
            location: DidValidationLocation::from_legacy_json_name(wire.location.as_ref())
                .ok_or_else(|| de::Error::custom(DiagnosticErrorReason::InvalidIssue))?,
            index: wire.index,
        })
    }
}

impl DidValidationIssue {
    /// Construct an issue without a repeated-field index.
    #[must_use]
    pub const fn new(code: DidValidationCode, location: DidValidationLocation) -> Self {
        Self {
            code,
            location,
            index: None,
        }
    }

    /// Construct an issue for a repeated-field entry.
    #[must_use]
    pub const fn indexed(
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

// Keep the semantic enum independent of the schema's legacy wire spelling.
impl serde::Serialize for DidValidationSeverity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = match self {
            Self::Error => reallyme_ssi_proto::generated::legacy_did_validation::DidValidationSeverity::DID_VALIDATION_SEVERITY_ERROR,
            Self::Warning => reallyme_ssi_proto::generated::legacy_did_validation::DidValidationSeverity::DID_VALIDATION_SEVERITY_WARNING,
        };
        value.serialize_legacy(serializer)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported legacy value")]
enum DidValidationSeverityJsonErrorReason {
    Unsupported,
}

impl<'de> serde::Deserialize<'de> for DidValidationSeverity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = reallyme_ssi_proto::generated::legacy_did_validation::DidValidationSeverity::deserialize_legacy(deserializer)?;
        match value {
            reallyme_ssi_proto::generated::legacy_did_validation::DidValidationSeverity::DID_VALIDATION_SEVERITY_ERROR => Ok(Self::Error),
            reallyme_ssi_proto::generated::legacy_did_validation::DidValidationSeverity::DID_VALIDATION_SEVERITY_WARNING => Ok(Self::Warning),
            _ => Err(serde::de::Error::custom(DidValidationSeverityJsonErrorReason::Unsupported)),
        }
    }
}
