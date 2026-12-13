// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::jwk::Jwk;
use reallyme_ssi_proto::generated::proto::identity::status::v1::CredentialStatusMethod;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use crate::{
    verify_token_status_list_jwt, CredentialStatusConfigurationError, TokenStatusListError,
    TokenStatusListFreshnessPolicy, TokenStatusValue, ValidatedCredentialStatusConfiguration,
};

/// Failure to check a configured JWT status list reference.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ConfiguredTokenStatusError {
    /// The configuration did not select an admissible Token Status List check.
    #[error("credential status configuration rejected")]
    Configuration(#[from] CredentialStatusConfigurationError),
    /// The authenticated list or the selected status did not pass verification.
    #[error("token status list verification failed")]
    Verification(#[from] TokenStatusListError),
}

impl From<ConfiguredTokenStatusError> for IdentityCoreErrorReason {
    fn from(error: ConfiguredTokenStatusError) -> Self {
        match error {
            ConfiguredTokenStatusError::Configuration(source) => source.into(),
            ConfiguredTokenStatusError::Verification(source) => source.into(),
        }
    }
}

/// Verify a signed Token Status List JWT and read the configured entry.
///
/// The caller supplies the key it trusts for the configured status source.
/// The authenticated JWT subject must match the exact configured list URI.
/// Both invalid and suspended values are returned to the caller regardless
/// of purpose, since the token list encodes both outcomes in the same entry.
pub fn verify_configured_token_status_list_jwt(
    configuration: &ValidatedCredentialStatusConfiguration<'_>,
    jwt: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    now_unix: u64,
) -> Result<TokenStatusValue, ConfiguredTokenStatusError> {
    use CredentialStatusConfigurationError as Error;

    if configuration.method() != CredentialStatusMethod::TokenStatusList {
        return Err(Error::Method.into());
    }
    let reference = configuration.list_reference().ok_or(Error::ListUri)?;
    let index = usize::try_from(reference.index()).map_err(|_| Error::ListIndex)?;
    let age = configuration
        .maximum_staleness()
        .ok_or(Error::MaximumStaleness)?;
    // NumericDate inputs count whole seconds. An integer age first becomes
    // stale at the ceiling of a positive fractional policy duration.
    let max_age_secs = age
        .as_secs()
        .checked_add(u64::from(age.subsec_nanos() != 0))
        .ok_or(Error::MaximumStaleness)?;
    let verified = verify_token_status_list_jwt(
        jwt,
        issuer_jwk,
        issuer_public_key,
        reference.uri().as_str(),
        now_unix,
        TokenStatusListFreshnessPolicy { max_age_secs },
    )?;
    Ok(verified.status(index)?)
}
