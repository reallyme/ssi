// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
    codec_json_value::Kind, CodecJsonValue,
};
use reallyme_ssi_proto::generated::proto::identity::credential::w3c::v1::{
    ProjectW3cCredentialSubjects, ProjectedW3cCredentialSubjects, W3cCredentialSubject,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use crate::w3c_document::{
    credential_member, is_absolute_identifier, with_credential_object, W3cJsonReason,
};

const SUBJECT_PROPERTY: &str = "credentialSubject";
const IDENTIFIER_PROPERTY: &str = "id";

/// Stable failures for W3C credential subject projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum W3cCredentialSubjectReason {
    /// The input is not an unambiguous bounded credential JSON object.
    InvalidDocument,
    /// The required credentialSubject property is absent.
    MissingCredentialSubject,
    /// One or more subject objects could not be read from the property.
    InvalidCredentialSubject,
    /// A subject object must contain at least one claim in addition to its optional identifier.
    SubjectHasNoClaims,
    /// A present subject identifier must be a single absolute URL.
    InvalidSubjectIdentifier,
    /// An input or output exceeds the bounds of the projection.
    ResourceLimit,
}

/// Error reading the subject objects of a W3C credential JSON document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("W3C credential subject projection failed ({reason:?})")]
pub struct W3cCredentialSubjectError {
    /// Deterministic class without credential data.
    pub reason: W3cCredentialSubjectReason,
}

impl From<W3cCredentialSubjectReason> for W3cCredentialSubjectError {
    fn from(reason: W3cCredentialSubjectReason) -> Self {
        Self { reason }
    }
}

impl From<W3cCredentialSubjectError> for IdentityCoreErrorReason {
    fn from(error: W3cCredentialSubjectError) -> Self {
        match error.reason {
            W3cCredentialSubjectReason::InvalidDocument => {
                Self::IDENTITY_CORE_ERROR_REASON_VC_INVALID_CREDENTIAL
            }
            W3cCredentialSubjectReason::MissingCredentialSubject
            | W3cCredentialSubjectReason::InvalidCredentialSubject => {
                Self::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_SUBJECT
            }
            W3cCredentialSubjectReason::SubjectHasNoClaims => {
                Self::IDENTITY_CORE_ERROR_REASON_VC_API_MISSING_REQUIRED_CLAIM
            }
            W3cCredentialSubjectReason::InvalidSubjectIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_SUBJECT_ID
            }
            W3cCredentialSubjectReason::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

type Result<T> = core::result::Result<T, W3cCredentialSubjectError>;

use W3cCredentialSubjectReason as Reason;

/// Reads the VC Data Model 2.0 credentialSubject property and its optional IDs.
///
/// The protobuf result preserves one entry per JSON subject object, including
/// objects without an identifier. This projection validates the compact JSON
/// property names and shapes. Authentication, JSON-LD processing, and other
/// credential checks belong to the caller's verification profile.
pub fn project_w3c_credential_subjects(
    request: &ProjectW3cCredentialSubjects,
) -> Result<ProjectedW3cCredentialSubjects> {
    with_credential_object(request.credential_json.as_slice(), |root| {
        let value =
            credential_member(root, SUBJECT_PROPERTY).ok_or(Reason::MissingCredentialSubject)?;
        let subjects = match value.kind.as_ref() {
            Some(Kind::ObjectValue(_)) => vec![project_subject(value)?],
            Some(Kind::ArrayValue(array)) if !array.values.is_empty() => array
                .values
                .iter()
                .map(project_subject)
                .collect::<Result<Vec<_>>>()?,
            _ => return Err(Reason::InvalidCredentialSubject.into()),
        };
        Ok(ProjectedW3cCredentialSubjects::default().with_subjects(subjects))
    })
}

impl From<W3cJsonReason> for W3cCredentialSubjectError {
    fn from(reason: W3cJsonReason) -> Self {
        match reason {
            W3cJsonReason::InvalidDocument => Reason::InvalidDocument.into(),
            W3cJsonReason::ResourceLimit => Reason::ResourceLimit.into(),
        }
    }
}

fn project_subject(value: &CodecJsonValue) -> Result<W3cCredentialSubject> {
    let Some(Kind::ObjectValue(object)) = value.kind.as_ref() else {
        return Err(Reason::InvalidCredentialSubject.into());
    };
    // An alternate JSON-LD ID encoding would bypass the single compact id
    // field admitted by this projection.
    if credential_member(object, "@id").is_some() {
        return Err(Reason::InvalidSubjectIdentifier.into());
    }
    let mut subject = W3cCredentialSubject::default();
    if let Some(id) = credential_member(object, IDENTIFIER_PROPERTY) {
        let Some(Kind::StringValue(text)) = id.kind.as_ref() else {
            return Err(Reason::InvalidSubjectIdentifier.into());
        };
        let id = text.as_str();
        if !is_absolute_identifier(id) {
            return Err(Reason::InvalidSubjectIdentifier.into());
        }
        subject = subject.with_id(id);
    }
    if !object.members.iter().any(|member| {
        let name = member.name.as_str();
        name != IDENTIFIER_PROPERTY && !name.starts_with('@')
    }) {
        return Err(Reason::SubjectHasNoClaims.into());
    }
    Ok(subject)
}
