// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;
use reallyme_ssi_proto::generated::proto::identity::credential::w3c::v1::{
    ProjectW3cCredentialIssuer, ProjectedW3cCredentialIssuer,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use crate::w3c_document::{
    credential_member, is_absolute_identifier, with_credential_object, W3cJsonReason,
};

include!("generated/project_w3c_issuer_models_api.rs");

include!("generated/project_w3c_issuer_domain_api.rs");

impl From<W3cCredentialIssuerReason> for W3cCredentialIssuerError {
    fn from(reason: W3cCredentialIssuerReason) -> Self {
        Self { reason }
    }
}

impl From<W3cCredentialIssuerError> for IdentityCoreErrorReason {
    fn from(error: W3cCredentialIssuerError) -> Self {
        match error.reason {
            W3cCredentialIssuerReason::InvalidDocument => {
                Self::IDENTITY_CORE_ERROR_REASON_VC_INVALID_CREDENTIAL
            }
            W3cCredentialIssuerReason::MissingIssuer => {
                Self::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_ISSUER
            }
            W3cCredentialIssuerReason::InvalidIssuerIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ISSUER_ID
            }
            W3cCredentialIssuerReason::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

impl From<W3cJsonReason> for W3cCredentialIssuerError {
    fn from(reason: W3cJsonReason) -> Self {
        match reason {
            W3cJsonReason::InvalidDocument => W3cCredentialIssuerReason::InvalidDocument.into(),
            W3cJsonReason::ResourceLimit => W3cCredentialIssuerReason::ResourceLimit.into(),
        }
    }
}

include!("generated/project_w3c_issuer_operations_api.rs");

fn project_w3c_credential_issuer_impl(
    request: &ProjectW3cCredentialIssuer,
) -> Result<ProjectedW3cCredentialIssuer, W3cCredentialIssuerError> {
    use W3cCredentialIssuerReason as Reason;

    with_credential_object(request.credential_json.as_slice(), |root| {
        let issuer = credential_member(root, "issuer").ok_or(Reason::MissingIssuer)?;
        let identifier = match issuer.kind.as_ref() {
            Some(Kind::StringValue(text)) => text.as_str(),
            Some(Kind::ObjectValue(object)) if credential_member(object, "@id").is_none() => {
                let value =
                    credential_member(object, "id").ok_or(Reason::InvalidIssuerIdentifier)?;
                let Some(Kind::StringValue(text)) = value.kind.as_ref() else {
                    return Err(Reason::InvalidIssuerIdentifier.into());
                };
                text.as_str()
            }
            _ => return Err(Reason::InvalidIssuerIdentifier.into()),
        };
        if !is_absolute_identifier(identifier) {
            return Err(Reason::InvalidIssuerIdentifier.into());
        }
        Ok(ProjectedW3cCredentialIssuer::default().with_issuer_id(identifier))
    })
}
