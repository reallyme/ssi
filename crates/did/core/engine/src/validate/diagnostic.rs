// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::generated::legacy_did_validation::LegacyDidValidationIssue;
use reallyme_ssi_proto::GuardedJsonLabel;
use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};

/// Severity assigned to a DID validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DidValidationSeverity {
    /// The DID document is not valid unless this issue is resolved.
    Error,

    /// The DID document may be valid, but validation could not prove an optional external claim.
    Warning,
}

/// Stable machine-readable category for a DID validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DidValidationCode {
    /// Required DID document contexts are missing, reordered, or duplicated.
    ContextInvalid,
    /// The DID identifier or genesis binding is not valid.
    IdentifierInvalid,
    /// A controller field is absent, malformed, or inconsistent with canonical core.
    ControllerInvalid,
    /// An `alsoKnownAs` entry is malformed.
    AlsoKnownAsInvalid,
    /// The sequence, previous CID, nonce, or key history state is malformed.
    CoreStateInvalid,
    /// `coreCbor` is not base64url.
    CoreCborEncodingInvalid,
    /// `coreCbor` is not canonical DAG-CBOR.
    CoreCborCanonicalInvalid,
    /// `currentCore` does not match the canonical core bytes.
    CoreCidMismatch,
    /// The decoded canonical core does not have the expected map shape.
    CoreShapeInvalid,
    /// The decoded canonical core does not match the DID document projection.
    CoreProjectionMismatch,
    /// A verification method is missing, malformed, duplicated, or semantically inconsistent.
    VerificationMethodInvalid,
    /// A relationship array is malformed or inconsistent with canonical core.
    RelationshipInvalid,
    /// A service entry is missing, duplicated, malformed, or inconsistent with canonical core.
    ServiceInvalid,
    /// The update policy is missing, malformed, or references unknown verification methods.
    UpdatePolicyInvalid,
    /// An attestation is malformed or references unsupported material.
    AttestationInvalid,
    /// An attestation signature failed cryptographic verification.
    AttestationSignatureInvalid,
    /// The configured update policy is not satisfied by attestations.
    AttestationPolicyNotSatisfied,
    /// A Data Integrity proof is absent, malformed, or uses unsupported schema values.
    DataIntegrityProofInvalid,
    /// A domain verification binding is malformed or internally inconsistent.
    DomainBindingInvalid,
    /// Domain verification was not performed because caller-supplied resolvers were missing.
    DomainVerificationSkipped,
    /// Domain verification ran but did not validate the claimed binding.
    DomainVerificationFailed,
    /// Domain verification could not be evaluated because the supplied response was missing or malformed.
    DomainVerificationUnavailable,
    /// An internal invariant expected by the validator was violated.
    InternalInvariantViolation,
    /// A non-genesis document was validated without the previous core state, so
    /// its attestations could not be authorized against the prior update policy.
    TransitionAuthorityUnverified,
    /// The supplied previous document is invalid, deactivated, or does not
    /// directly precede the document under validation.
    TransitionInvalid,
    /// More than one valid successor was observed for the same previous core.
    TransitionEquivocation,
    /// A collection or encoded field exceeds the validator's resource limits.
    ResourceLimitExceeded,
}

/// Stable location category for a DID validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DidValidationLocation {
    /// The top-level DID document.
    Document,
    /// The `@context` field.
    Context,
    /// The DID `id` field.
    Id,
    /// The `controller` field.
    Controller,
    /// The `alsoKnownAs` field.
    AlsoKnownAs,
    /// The canonical core state fields.
    Core,
    /// The `keyHistory` field.
    KeyHistory,
    /// The `nonce` field.
    Nonce,
    /// The `verificationMethod` array.
    VerificationMethod,
    /// A relationship array.
    Relationship,
    /// The `service` array.
    Service,
    /// The `updatePolicy` field.
    UpdatePolicy,
    /// The `attestations` field.
    Attestation,
    /// The Data Integrity `proof` field.
    DataIntegrityProof,
    /// The `domainVerification` field.
    DomainVerification,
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
#[error("invalid DID validation label")]
struct InvalidDiagnosticLabel;

impl de::Error for InvalidDiagnosticLabel {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self
    }
}

fn encode_label<T: Serialize>(value: T) -> Result<GuardedJsonLabel, InvalidDiagnosticLabel> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(label)) => Ok(label.into()),
        _ => Err(InvalidDiagnosticLabel),
    }
}

fn decode_label<'a, T: Deserialize<'a>>(label: &'a str) -> Result<T, InvalidDiagnosticLabel> {
    T::deserialize(de::value::StrDeserializer::new(label))
}

impl Serialize for DidValidationIssue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut wire = LegacyDidValidationIssue::default();
        wire.code = encode_label(self.code).map_err(ser::Error::custom)?;
        wire.location = encode_label(self.location).map_err(ser::Error::custom)?;
        wire.index = self.index;
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DidValidationIssue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyDidValidationIssue::deserialize(deserializer)?;
        Ok(Self {
            code: decode_label(wire.code.as_ref()).map_err(de::Error::custom)?,
            location: decode_label(wire.location.as_ref()).map_err(de::Error::custom)?,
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
