// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DNS-pinned HTTPS transport for protocol metadata.

use core::fmt;
use core::num::NonZeroU16;
use std::net::IpAddr;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{validate_metadata_issuer, AuthorizationServerMetadata};
use crate::error::{OauthError, OauthResult, Reason};
use crate::guard_parsed_url::ParsedUrlOwner;
use crate::metadata_url::authorization_server_metadata_url_for_validated_issuer;
use crate::sensitive::zeroize_option;
use crate::validation::{is_public_ip, MAX_JSON_BYTES};

const HTTP_STATUS_OK: u16 = 200;
const HTTP_REDIRECT_STATUS_START: u16 = 300;
const HTTP_REDIRECT_STATUS_END: u16 = 399;
const MAX_METADATA_ADDRESSES: usize = 16;
const MAX_METADATA_MEDIA_TYPE_BYTES: usize = 256;

include!("generated/metadata_transport_models_api.rs");

include!("generated/metadata_transport_providers_api.rs");

include!("generated/metadata_transport_api.rs");

include!("generated/metadata_transport_methods_api.rs");

impl MetadataFetchRequest {
    fn url_impl(&self) -> &str {
        &self.url
    }

    fn host_impl(&self) -> &str {
        &self.host
    }

    const fn port_impl(&self) -> NonZeroU16 {
        self.port
    }

    const fn accept_media_type_impl(&self) -> &'static str {
        self.media.as_str()
    }

    fn approved_addresses_impl(&self) -> &[IpAddr] {
        &self.approved_addresses
    }

    const fn address_policy_impl(&self) -> MetadataAddressPolicy {
        self.address_policy
    }

    const fn max_response_bytes_impl(&self) -> usize {
        MAX_JSON_BYTES
    }

    const fn redirects_allowed_impl(&self) -> bool {
        false
    }
}

impl fmt::Debug for MetadataFetchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MetadataFetchRequest([REDACTED])")
    }
}

impl MetadataConnectionEvidence {
    fn new_impl(
        peer_address: IpAddr,
        peer_port: NonZeroU16,
        authenticated_host: String,
        effective_url: String,
    ) -> Self {
        Self {
            peer_address,
            peer_port,
            authenticated_host,
            effective_url,
        }
    }
}

impl fmt::Debug for MetadataConnectionEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MetadataConnectionEvidence([REDACTED])")
    }
}

impl Zeroize for MetadataConnectionEvidence {
    fn zeroize(&mut self) {
        self.peer_address = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        self.peer_port = NonZeroU16::MIN;
        self.authenticated_host.zeroize();
        self.effective_url.zeroize();
    }
}

impl Drop for MetadataConnectionEvidence {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MetadataConnectionEvidence {}

impl MetadataFetchResponse {
    fn new_impl(
        status: u16,
        content_type: Option<String>,
        content_length: Option<u64>,
        redirect_location: Option<String>,
        body: Vec<u8>,
        connection: MetadataConnectionEvidence,
    ) -> Self {
        Self {
            status,
            content_type,
            content_length,
            redirect_location,
            body,
            connection,
        }
    }
}

impl fmt::Debug for MetadataFetchResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MetadataFetchResponse([REDACTED])")
    }
}

impl Zeroize for MetadataFetchResponse {
    fn zeroize(&mut self) {
        self.status = 0;
        zeroize_option(&mut self.content_type);
        self.content_length = None;
        zeroize_option(&mut self.redirect_location);
        self.body.zeroize();
        self.body.clear();
        self.connection.zeroize();
    }
}

impl Drop for MetadataFetchResponse {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MetadataFetchResponse {}

fn fetch_authorization_server_metadata_impl(
    fetcher: &dyn MetadataFetcher,
    issuer: &str,
) -> OauthResult<AuthorizationServerMetadata> {
    fetch_authorization_server_metadata_with_policy(
        fetcher,
        issuer,
        MetadataAddressPolicy::default(),
    )
}

fn fetch_authorization_server_metadata_with_policy_impl(
    fetcher: &dyn MetadataFetcher,
    issuer: &str,
    address_policy: MetadataAddressPolicy,
) -> OauthResult<AuthorizationServerMetadata> {
    validate_metadata_issuer(issuer, address_policy)?;
    let metadata_url = Zeroizing::new(authorization_server_metadata_url_for_validated_issuer(
        issuer,
    )?);
    let body = fetch_bound_metadata(
        fetcher,
        metadata_url,
        address_policy,
        MetadataMediaType::Json,
    )?;
    let body =
        core::str::from_utf8(body.as_slice()).map_err(|_| OauthError::new(Reason::InvalidJson))?;
    let metadata =
        AuthorizationServerMetadata::parse_json_with_address_policy(body, address_policy)?;
    if metadata.issuer != issuer {
        return Err(OauthError::new(Reason::AuthorizationServerIssuerMismatch));
    }
    Ok(metadata)
}

impl MetadataMediaType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::EntityStatement => "application/entity-statement+jwt",
        }
    }
}

pub(crate) fn fetch_bound_metadata(
    fetcher: &dyn MetadataFetcher,
    url: Zeroizing<String>,
    address_policy: MetadataAddressPolicy,
    media: MetadataMediaType,
) -> OauthResult<Zeroizing<Vec<u8>>> {
    let owner = ParsedUrlOwner::parse(url.as_str())?;
    let parsed = owner.as_url()?;
    let host = parsed
        .host_str()
        .map(|host| Zeroizing::new(host.to_owned()))
        .ok_or_else(|| OauthError::new(Reason::InvalidUrl))?;
    let port = parsed
        .port_or_known_default()
        .and_then(NonZeroU16::new)
        .ok_or_else(|| OauthError::new(Reason::InvalidUrl))?;
    let approved_addresses = fetcher.resolve_metadata_host(&host)?;
    validate_metadata_addresses(address_policy, &approved_addresses)?;
    let request = MetadataFetchRequest {
        url,
        host,
        port,
        approved_addresses,
        address_policy,
        media,
    };
    let mut response = fetcher.fetch_metadata_response(&request)?;
    validate_connection_binding(&request, &response)?;
    validate_metadata_http_response(&response, media)?;
    Ok(Zeroizing::new(core::mem::take(&mut response.body)))
}

fn validate_metadata_addresses(
    address_policy: MetadataAddressPolicy,
    addresses: &[IpAddr],
) -> OauthResult<()> {
    if addresses.is_empty() || addresses.len() > MAX_METADATA_ADDRESSES {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    let all_allowed = match address_policy {
        MetadataAddressPolicy::PublicInternet => {
            addresses.iter().all(|address| is_public_ip(*address))
        }
        MetadataAddressPolicy::LoopbackOnly => addresses.iter().all(IpAddr::is_loopback),
    };
    if !all_allowed {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    Ok(())
}

fn validate_connection_binding(
    request: &MetadataFetchRequest,
    response: &MetadataFetchResponse,
) -> OauthResult<()> {
    if !request
        .approved_addresses
        .contains(&response.connection.peer_address)
        || request.port != response.connection.peer_port
        || request.host.as_str() != response.connection.authenticated_host
    {
        return Err(OauthError::new(Reason::MetadataConnectionBindingFailed));
    }
    if request.url.as_str() != response.connection.effective_url {
        return Err(OauthError::new(Reason::MetadataRedirectRejected));
    }
    Ok(())
}

fn validate_metadata_http_response(
    response: &MetadataFetchResponse,
    media: MetadataMediaType,
) -> OauthResult<()> {
    if (HTTP_REDIRECT_STATUS_START..=HTTP_REDIRECT_STATUS_END).contains(&response.status)
        || response.redirect_location.is_some()
    {
        return Err(OauthError::new(Reason::MetadataRedirectRejected));
    }
    if response.status != HTTP_STATUS_OK {
        return Err(OauthError::new(Reason::MetadataHttpStatusRejected));
    }
    if response.body.len() > MAX_JSON_BYTES
        || response.content_length.is_some_and(|length| {
            usize::try_from(length)
                .map(|value| value > MAX_JSON_BYTES || value != response.body.len())
                .unwrap_or(true)
        })
    {
        return Err(OauthError::new(Reason::MetadataResponseTooLarge));
    }
    validate_metadata_media_type(response.content_type.as_deref(), media)
}

fn validate_metadata_media_type(value: Option<&str>, media: MetadataMediaType) -> OauthResult<()> {
    let value = value.ok_or_else(|| OauthError::new(Reason::MetadataMediaTypeRejected))?;
    if value.is_empty()
        || value.len() > MAX_METADATA_MEDIA_TYPE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(OauthError::new(Reason::MetadataMediaTypeRejected));
    }
    let mut parts = value.split(';');
    let base = parts
        .next()
        .ok_or_else(|| OauthError::new(Reason::MetadataMediaTypeRejected))?;
    if !base.trim().eq_ignore_ascii_case(media.as_str()) {
        return Err(OauthError::new(Reason::MetadataMediaTypeRejected));
    }
    let mut saw_charset = false;
    for parameter in parts {
        if matches!(media, MetadataMediaType::EntityStatement) {
            return Err(OauthError::new(Reason::MetadataMediaTypeRejected));
        }
        let (name, parameter_value) = parameter
            .split_once('=')
            .ok_or_else(|| OauthError::new(Reason::MetadataMediaTypeRejected))?;
        let parameter_value = parameter_value.trim();
        let parameter_value = parameter_value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(parameter_value);
        if saw_charset
            || !name.trim().eq_ignore_ascii_case("charset")
            || !parameter_value.eq_ignore_ascii_case("utf-8")
        {
            return Err(OauthError::new(Reason::MetadataMediaTypeRejected));
        }
        saw_charset = true;
    }
    Ok(())
}
