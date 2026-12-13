// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_registration as wire;
use reallyme_ssi_proto::GuardedJsonString;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::validation::{
    validate_claim_path, validate_item_count, validate_items, validate_metadata,
    validate_sd_jwt_metadata,
};
use super::{BoundedText, ClaimPath, CredentialMetadata, MsoMdocMetadata};
use crate::json::deserialize_strict;
use crate::{RegistrationError, RegistrationErrorReason};

const MAX_CREDENTIAL_REQUEST_JSON_BYTES: usize = 64 * 1_024;

/// Strict TS5 credential request.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CredentialRequest {
    format: BoundedText,
    meta: CredentialMetadata,
    claims: Vec<ClaimPath>,
}

impl CredentialRequest {
    /// Parse one bounded TS5 credential request with the same rules used for
    /// signed WRPRC and registrar records.
    ///
    /// This is for comparing a protocol request with authenticated registration
    /// scope. Parsing alone does not establish that the request is authorized.
    pub fn from_json(input: &[u8]) -> Result<Self, RegistrationError> {
        if input.is_empty() || input.len() > MAX_CREDENTIAL_REQUEST_JSON_BYTES {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InputTooLarge,
            ));
        }
        let raw: super::raw::RawCredential = deserialize_strict(input)?;
        raw.validate()
    }

    /// Check whether this authenticated registration entry covers every
    /// format, metadata value, and claim path of a validated request.
    #[must_use]
    pub fn authorizes_requested(&self, requested: &Self) -> bool {
        self.authorizes(requested)
    }

    pub(crate) fn try_new(
        format: GuardedJsonString,
        meta: std::collections::BTreeMap<GuardedJsonString, crate::json::StrictValue>,
        claims: Vec<GuardedJsonString>,
    ) -> Result<Self, RegistrationError> {
        validate_items(&claims, true)?;
        let meta = validate_metadata(meta)?;
        Self::try_new_with_metadata(format, meta, claims)
    }

    pub(crate) fn try_new_with_metadata(
        format: GuardedJsonString,
        meta: CredentialMetadata,
        claims: Vec<GuardedJsonString>,
    ) -> Result<Self, RegistrationError> {
        Self::try_new_with_claim_paths(
            BoundedText::try_from_owned(format)?,
            meta,
            claims.into_iter(),
            BoundedText::try_from_owned,
        )
    }

    fn try_new_with_claim_paths<P: AsRef<str>>(
        format: BoundedText,
        meta: CredentialMetadata,
        paths: impl ExactSizeIterator<Item = P>,
        bound_path: impl Fn(P) -> Result<BoundedText, RegistrationError>,
    ) -> Result<Self, RegistrationError> {
        validate_item_count(paths.len(), true)?;
        let metadata_matches_format = matches!(
            (format.expose(), &meta),
            ("dc+sd-jwt", CredentialMetadata::DcSdJwt(_))
                | ("mso_mdoc", CredentialMetadata::MsoMdoc(_))
        );
        if !metadata_matches_format {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::SemanticBindingMismatch,
            ));
        }
        let mut claims = Vec::new();
        claims.try_reserve_exact(paths.len()).map_err(|_| {
            RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
        })?;
        for path in paths {
            validate_claim_path(path.as_ref())?;
            claims.push(ClaimPath {
                path: bound_path(path)?,
            });
        }
        let has_duplicate_claim = claims.iter().enumerate().any(|(index, claim)| {
            claims
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other.path() == claim.path())
        });
        if has_duplicate_claim {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            ));
        }
        Ok(Self {
            format,
            meta,
            claims,
        })
    }

    /// Returns the registered credential format.
    #[must_use]
    pub fn format(&self) -> &str {
        self.format.expose()
    }

    /// Returns the format-specific registered metadata.
    #[must_use]
    pub const fn metadata(&self) -> &CredentialMetadata {
        &self.meta
    }

    /// Returns the requested claim paths.
    #[must_use]
    pub fn claims(&self) -> &[ClaimPath] {
        &self.claims
    }

    pub(crate) fn authorizes(&self, requested: &Self) -> bool {
        if self.format() != requested.format() {
            return false;
        }
        let metadata_authorized = match (&self.meta, &requested.meta) {
            (CredentialMetadata::DcSdJwt(registered), CredentialMetadata::DcSdJwt(requested)) => {
                requested.vct_values.iter().all(|requested_value| {
                    registered.vct_values.iter().any(|registered_value| {
                        registered_value.expose() == requested_value.expose()
                    })
                })
            }
            (CredentialMetadata::MsoMdoc(registered), CredentialMetadata::MsoMdoc(requested)) => {
                registered.doctype_value.expose() == requested.doctype_value.expose()
            }
            _ => false,
        };
        metadata_authorized
            && requested.claims.iter().all(|requested_claim| {
                self.claims
                    .iter()
                    .any(|registered_claim| registered_claim.path() == requested_claim.path())
            })
    }
}

impl TryFrom<&wire::LegacyCredentialRequest> for CredentialRequest {
    type Error = RegistrationError;

    /// Validate a generated registration request before comparing it with
    /// authenticated registration scope.
    fn try_from(request: &wire::LegacyCredentialRequest) -> Result<Self, Self::Error> {
        use wire::__buffa::oneof::credential_metadata::Kind;

        let kind = request
            .meta
            .as_option()
            .and_then(|meta| meta.kind.as_ref())
            .ok_or(RegistrationError::from_reason(
                RegistrationErrorReason::MissingField,
            ))?;
        let metadata = match kind {
            // A requested SD-JWT VC must name a VCT so the scope comparison
            // cannot succeed on an empty set of requested credential types.
            Kind::DcSdJwt(value) => validate_sd_jwt_metadata(
                value
                    .vct_values
                    .iter()
                    .map(|value| BoundedText::try_new(value)),
                true,
            )?,
            Kind::MsoMdoc(value) => CredentialMetadata::MsoMdoc(MsoMdocMetadata {
                doctype_value: BoundedText::try_new(&value.doctype_value)?,
            }),
        };
        Self::try_new_with_claim_paths(
            BoundedText::try_new(&request.format)?,
            metadata,
            request.claims.iter().map(|claim| claim.path.as_str()),
            BoundedText::try_new,
        )
    }
}

#[cfg(test)]
#[path = "credential_request_tests.rs"]
mod credential_request_tests;
