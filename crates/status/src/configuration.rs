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

include!("generated/configuration_models_api.rs");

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

include!("generated/configuration_methods_api.rs");

impl<'a> ValidatedCredentialStatusConfiguration<'a> {
    fn configuration_id_impl(&self) -> &'a str {
        self.wire.configuration_id.as_ref()
    }

    fn status_source_id_impl(&self) -> Option<&'a str> {
        self.wire.status_source_id.as_deref()
    }

    const fn method_impl(&self) -> Method {
        self.method
    }

    const fn purpose_impl(&self) -> Option<StatusPurpose> {
        self.purpose
    }

    const fn maximum_staleness_impl(&self) -> Option<Duration> {
        self.maximum_staleness
    }

    const fn list_reference_impl(&self) -> Option<&ConfiguredCredentialStatusList<'a>> {
        self.list.as_ref()
    }
}

impl<'a> ConfiguredCredentialStatusList<'a> {
    const fn id_impl(&self) -> &'a str {
        self.id
    }

    const fn uri_impl(&self) -> &'a UriStr {
        self.uri
    }

    const fn index_impl(&self) -> u64 {
        self.index
    }
}

include!("generated/configuration_operations_api.rs");

fn validate_credential_status_configuration_impl(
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
