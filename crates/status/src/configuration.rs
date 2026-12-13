// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::time::Duration;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use iri_string::types::UriStr;
use reallyme_ssi_proto::generated::proto::identity::{
    credential::v1::StatusPurpose as WirePurpose,
    status::v1::{CredentialStatusConfiguration, CredentialStatusMethod as Method},
};
use thiserror::Error;

use crate::StatusPurpose;

const MAX_IDENTIFIER_BYTES: usize = 512;
const MAX_LIST_URI_BYTES: usize = 4_096;
const MAX_INDEX_DIGITS: usize = 128;
const MAX_PROTO_DURATION_SECONDS: u64 = 315_576_000_000;
const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// Failure to admit a credential status configuration.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CredentialStatusConfigurationError {
    /// The method is absent or outside the schema's supported vocabulary.
    #[error("unsupported credential status method")]
    Method,
    /// The configuration identifier is absent or invalid.
    #[error("invalid credential status configuration identifier")]
    ConfigurationId,
    /// The source identifier is invalid or inconsistent with the method.
    #[error("invalid credential status source identifier")]
    SourceId,
    /// The list identifier is invalid or inconsistent with the method.
    #[error("invalid credential status list identifier")]
    ListId,
    /// The list URI is invalid or inconsistent with the method.
    #[error("invalid credential status list URI")]
    ListUri,
    /// The decimal index cannot address a supported list.
    #[error("invalid credential status list index")]
    ListIndex,
    /// The purpose is absent or inconsistent with the method.
    #[error("invalid credential status purpose")]
    Purpose,
    /// The freshness duration is absent or inconsistent with the method.
    #[error("invalid credential status maximum staleness")]
    MaximumStaleness,
}

impl From<CredentialStatusConfigurationError> for IdentityCoreErrorReason {
    fn from(error: CredentialStatusConfigurationError) -> Self {
        match error {
            CredentialStatusConfigurationError::Method => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNSUPPORTED
            }
            CredentialStatusConfigurationError::ConfigurationId
            | CredentialStatusConfigurationError::SourceId
            | CredentialStatusConfigurationError::ListId => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            CredentialStatusConfigurationError::ListUri => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_STATUS_LIST_URL
            }
            CredentialStatusConfigurationError::ListIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_INDEX
            }
            CredentialStatusConfigurationError::Purpose => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNSUPPORTED_PURPOSE
            }
            CredentialStatusConfigurationError::MaximumStaleness => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_TIME_WINDOW
            }
        }
    }
}

/// The immutable, validated configuration and its parsed method parameters.
pub struct ValidatedCredentialStatusConfiguration<'a> {
    wire: &'a CredentialStatusConfiguration,
    method: Method,
    purpose: Option<StatusPurpose>,
    maximum_staleness: Option<Duration>,
    list: Option<ConfiguredCredentialStatusList<'a>>,
}

/// A credential's status list reference admitted against the local bounds.
pub struct ConfiguredCredentialStatusList<'a> {
    id: &'a str,
    uri: &'a UriStr,
    index: u64,
}

impl<'a> ValidatedCredentialStatusConfiguration<'a> {
    /// Identifier of this relying-party configuration.
    #[must_use]
    pub fn configuration_id(&self) -> &'a str {
        self.wire.configuration_id.as_ref()
    }

    /// Identifier for the status source that the caller must trust and select.
    #[must_use]
    pub fn status_source_id(&self) -> Option<&'a str> {
        self.wire.status_source_id.as_deref()
    }

    /// Schema-owned status method.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// Status purpose for methods that check revocation or suspension.
    #[must_use]
    pub const fn purpose(&self) -> Option<StatusPurpose> {
        self.purpose
    }

    /// Maximum admitted age of evidence for online status methods.
    #[must_use]
    pub const fn maximum_staleness(&self) -> Option<Duration> {
        self.maximum_staleness
    }

    /// Reference to the selected entry for a list-based method.
    #[must_use]
    pub const fn list_reference(&self) -> Option<&ConfiguredCredentialStatusList<'a>> {
        self.list.as_ref()
    }
}

impl<'a> ConfiguredCredentialStatusList<'a> {
    /// Application-level list identifier within the configured source.
    #[must_use]
    pub const fn id(&self) -> &'a str {
        self.id
    }

    /// Exact authenticated list URI spelling to use when binding evidence.
    #[must_use]
    pub const fn uri(&self) -> &'a UriStr {
        self.uri
    }

    /// Zero-based position in the list.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.index
    }
}

/// Validate a configuration before selecting trusted evidence and keys.
///
/// A list check needs an explicit source, list identifier, URI, index and
/// positive freshness ceiling. Non-list methods reject list selectors so a
/// malformed configuration cannot silently fall back to a different check.
pub fn validate_credential_status_configuration(
    configuration: &CredentialStatusConfiguration,
) -> Result<ValidatedCredentialStatusConfiguration<'_>, CredentialStatusConfigurationError> {
    use CredentialStatusConfigurationError as Error;

    let method = configuration
        .method
        .as_known()
        .filter(|method| *method != Method::Unspecified)
        .ok_or(Error::Method)?;
    if !valid_identifier(configuration.configuration_id.as_ref()) {
        return Err(Error::ConfigurationId);
    }
    let needs_evidence = !matches!(method, Method::ShortLived | Method::None);
    let source = configuration.status_source_id.as_deref();
    match source {
        Some(id) if method != Method::None && valid_identifier(id) => {}
        None if !needs_evidence => {}
        _ => return Err(Error::SourceId),
    }

    let maximum_staleness = match configuration.maximum_staleness.as_option() {
        Some(age) if needs_evidence => {
            let seconds = u64::try_from(age.seconds).map_err(|_| Error::MaximumStaleness)?;
            let nanos = u32::try_from(age.nanos).map_err(|_| Error::MaximumStaleness)?;
            if seconds > MAX_PROTO_DURATION_SECONDS
                || nanos >= NANOS_PER_SECOND
                || (seconds == 0 && nanos == 0)
            {
                return Err(Error::MaximumStaleness);
            }
            Some(Duration::new(seconds, nanos))
        }
        None if !needs_evidence => None,
        _ => return Err(Error::MaximumStaleness),
    };
    let purpose = match configuration.purpose.as_known() {
        Some(WirePurpose::Revocation) if needs_evidence => Some(StatusPurpose::Revocation),
        Some(WirePurpose::Suspension) if needs_evidence && method != Method::Crl => {
            Some(StatusPurpose::Suspension)
        }
        Some(WirePurpose::Unspecified) if !needs_evidence => None,
        _ => return Err(Error::Purpose),
    };
    let list = validate_list_reference(configuration, method)?;
    Ok(ValidatedCredentialStatusConfiguration {
        wire: configuration,
        method,
        purpose,
        maximum_staleness,
        list,
    })
}

fn validate_list_reference(
    configuration: &CredentialStatusConfiguration,
    method: Method,
) -> Result<Option<ConfiguredCredentialStatusList<'_>>, CredentialStatusConfigurationError> {
    use CredentialStatusConfigurationError as Error;

    let id = configuration.list_id.as_deref();
    let uri = configuration.status_list_uri.as_deref();
    let index = configuration.status_list_index.as_deref();
    if !matches!(
        method,
        Method::TokenStatusList | Method::BitstringStatusList
    ) {
        if id.is_some() {
            return Err(Error::ListId);
        }
        if uri.is_some() {
            return Err(Error::ListUri);
        }
        if index.is_some() {
            return Err(Error::ListIndex);
        }
        return Ok(None);
    }
    let id = id.filter(|id| valid_identifier(id)).ok_or(Error::ListId)?;
    let uri = uri
        .filter(|uri| uri.len() <= MAX_LIST_URI_BYTES)
        .and_then(|uri| UriStr::new(uri).ok())
        .ok_or(Error::ListUri)?;
    let authority = uri.authority_components();
    let web_uri = uri.scheme_str().eq_ignore_ascii_case("https")
        || uri.scheme_str().eq_ignore_ascii_case("http");
    if authority
        .as_ref()
        .is_some_and(|authority| authority.userinfo().is_some())
        || (web_uri && !authority.is_some_and(|authority| !authority.host().is_empty()))
    {
        return Err(Error::ListUri);
    }
    let index = index
        .filter(|index| {
            !index.is_empty()
                && index.len() <= MAX_INDEX_DIGITS
                && index.bytes().all(|byte| byte.is_ascii_digit())
        })
        .and_then(|index| index.parse::<u64>().ok())
        .ok_or(Error::ListIndex)?;
    Ok(Some(ConfiguredCredentialStatusList { id, uri, index }))
}

fn valid_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_IDENTIFIER_BYTES
        && !id
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}
