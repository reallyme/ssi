// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 8414 Authorization Server metadata.

use core::fmt;

use reallyme_ssi_proto::generated::legacy_oauth::LegacyAuthorizationServerMetadata;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{OauthError, OauthResult, Reason};
use crate::par::GrantType;
use crate::sensitive::{zeroize_option, zeroize_string_list};
use crate::strict_json::validate_strict_json;
use crate::validation::{
    validate_https_url, validate_issuer_identifier, validate_optional_string_list,
    validate_public_https_url, MAX_JSON_BYTES,
};

#[path = "metadata_transport.rs"]
pub(crate) mod transport;
pub use transport::{
    fetch_authorization_server_metadata, fetch_authorization_server_metadata_with_policy,
    MetadataAddressPolicy, MetadataConnectionEvidence, MetadataFetchRequest, MetadataFetchResponse,
    MetadataFetcher,
};

fn validate_metadata_issuer(
    issuer: &str,
    address_policy: MetadataAddressPolicy,
) -> OauthResult<()> {
    match address_policy {
        MetadataAddressPolicy::PublicInternet => validate_issuer_identifier(issuer),
        MetadataAddressPolicy::LoopbackOnly => {
            validate_https_url(issuer, false)?;
            let parsed =
                url::Url::parse(issuer).map_err(|_| OauthError::new(Reason::InvalidUrl))?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(OauthError::new(Reason::InvalidUrl));
            }
            Ok(())
        }
    }
}

include!("generated/metadata_models_api.rs");

#[path = "metadata_json.rs"]
mod json;

impl fmt::Debug for AuthorizationServerMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizationServerMetadata([REDACTED])")
    }
}

impl Zeroize for AuthorizationServerMetadata {
    fn zeroize(&mut self) {
        self.issuer.zeroize();
        zeroize_option(&mut self.authorization_endpoint);
        zeroize_option(&mut self.token_endpoint);
        zeroize_option(&mut self.pushed_authorization_request_endpoint);
        zeroize_option(&mut self.challenge_endpoint);
        zeroize_option(&mut self.jwks_uri);
        self.grant_types_supported = None;
        zeroize_string_list(&mut self.response_types_supported);
        zeroize_string_list(&mut self.code_challenge_methods_supported);
        zeroize_string_list(&mut self.dpop_signing_alg_values_supported);
        zeroize_string_list(&mut self.token_endpoint_auth_methods_supported);
        zeroize_string_list(&mut self.client_attestation_signing_alg_values_supported);
        zeroize_string_list(&mut self.client_attestation_pop_signing_alg_values_supported);
    }
}

impl Drop for AuthorizationServerMetadata {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AuthorizationServerMetadata {}

#[cfg(test)]
#[path = "metadata_tests.rs"]
mod tests;

include!("generated/metadata_methods_api.rs");

impl AuthorizationServerMetadata {
    fn new_impl(issuer: String) -> OauthResult<Self> {
        let metadata = Self {
            issuer,
            authorization_endpoint: None,
            token_endpoint: None,
            pushed_authorization_request_endpoint: None,
            challenge_endpoint: None,
            jwks_uri: None,
            grant_types_supported: None,
            response_types_supported: None,
            code_challenge_methods_supported: None,
            dpop_signing_alg_values_supported: None,
            require_pushed_authorization_requests: None,
            token_endpoint_auth_methods_supported: None,
            authorization_response_iss_parameter_supported: None,
            client_attestation_signing_alg_values_supported: None,
            client_attestation_pop_signing_alg_values_supported: None,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    fn parse_json_impl(body: &str) -> OauthResult<Self> {
        Self::parse_json_with_address_policy(body, MetadataAddressPolicy::PublicInternet)
    }

    fn parse_json_with_address_policy(
        body: &str,
        address_policy: MetadataAddressPolicy,
    ) -> OauthResult<Self> {
        if body.len() > MAX_JSON_BYTES {
            return Err(OauthError::new(Reason::InvalidJson));
        }
        validate_strict_json(body.as_bytes())?;
        // Parse the wire shape directly so domain-validation failures retain
        // their stable reason instead of being flattened into a serde error.
        let wire: LegacyAuthorizationServerMetadata = buffa::DecodeOptions::new()
            .with_max_message_size(MAX_JSON_BYTES)
            .decode_json_from_str(body)
            .map_err(|_| OauthError::new(Reason::InvalidJson))?;
        let metadata = json::from_projection(&wire)?;
        metadata.validate_with_address_policy(address_policy)?;
        Ok(metadata)
    }

    fn to_json_impl(&self) -> OauthResult<String> {
        self.validate()?;
        let mut encoded = crate::jwt::encode_bounded_json(&self.projection()?, MAX_JSON_BYTES)?;
        String::from_utf8(core::mem::take(&mut *encoded)).map_err(|error| {
            error.into_bytes().zeroize();
            OauthError::new(Reason::InvalidJson)
        })
    }

    fn validate_impl(&self) -> OauthResult<()> {
        self.validate_with_address_policy(MetadataAddressPolicy::PublicInternet)
    }

    fn validate_with_address_policy(
        &self,
        address_policy: MetadataAddressPolicy,
    ) -> OauthResult<()> {
        validate_metadata_issuer(&self.issuer, address_policy)?;
        for endpoint in [
            self.authorization_endpoint.as_deref(),
            self.token_endpoint.as_deref(),
            self.pushed_authorization_request_endpoint.as_deref(),
            self.challenge_endpoint.as_deref(),
            self.jwks_uri.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_metadata_endpoint(endpoint, &self.issuer, address_policy)?;
        }
        if let Some(grants) = &self.grant_types_supported {
            if grants.is_empty() {
                return Err(OauthError::new(Reason::MissingRequiredValue));
            }
        }
        validate_optional_string_list(&self.response_types_supported)?;
        validate_optional_string_list(&self.code_challenge_methods_supported)?;
        if let Some(methods) = &self.code_challenge_methods_supported {
            for method in methods {
                if method != "S256" {
                    return Err(OauthError::new(Reason::InvalidPkce));
                }
            }
        }
        validate_optional_string_list(&self.dpop_signing_alg_values_supported)?;
        validate_optional_string_list(&self.token_endpoint_auth_methods_supported)?;
        validate_optional_string_list(&self.client_attestation_signing_alg_values_supported)?;
        validate_optional_string_list(&self.client_attestation_pop_signing_alg_values_supported)?;
        Ok(())
    }
}

fn validate_metadata_endpoint(
    endpoint: &str,
    issuer: &str,
    address_policy: MetadataAddressPolicy,
) -> OauthResult<()> {
    if address_policy == MetadataAddressPolicy::PublicInternet {
        return validate_public_https_url(endpoint);
    }
    validate_https_url(endpoint, false)?;
    let endpoint_url =
        url::Url::parse(endpoint).map_err(|_| OauthError::new(Reason::InvalidUrl))?;
    let issuer_url = url::Url::parse(issuer).map_err(|_| OauthError::new(Reason::InvalidUrl))?;
    // The exceptional local lane must not turn metadata validation into a
    // general private-network URL allowlist. Endpoint ports may legitimately
    // differ, but the authenticated issuer hostname remains the boundary.
    if endpoint_url.host_str() != issuer_url.host_str() {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    Ok(())
}
