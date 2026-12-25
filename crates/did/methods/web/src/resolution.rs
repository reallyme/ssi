// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fail-closed did:web resolution over injected DNS and HTTPS boundaries.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::document::{
    parse_and_validate_did_web_document,
    parse_and_validate_did_web_document_with_json_ld_processor, DidWebDocument,
    DidWebDocumentLimits, DidWebJsonLdProcessor,
};
use crate::error::{DidWebError, DidWebErrorReason, DidWebTransportError};
use crate::method::{did_web_document_url, parse_did_web, DidWebIdentifier};

const HTTPS_DEFAULT_PORT: u16 = 443;
const HTTP_STATUS_OK: u16 = 200;
const REDIRECT_STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

include!("generated/resolution_models_api.rs");

impl Default for DidWebResolutionPolicy {
    fn default() -> Self {
        Self {
            max_redirects: 5,
            document_limits: DidWebDocumentLimits::default(),
            dns_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
        }
    }
}

include!("generated/resolution_providers_api.rs");

impl DidWebDestinationPolicy for PublicInternetDestinationPolicy {
    fn allows(&self, _domain: &str, address: IpAddr) -> bool {
        is_public_unicast(address)
    }
}

include!("generated/resolution_api.rs");

impl core::fmt::Debug for DidWebHttpResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidWebHttpResponse(<redacted>)")
    }
}

impl Zeroize for DidWebHttpResponse {
    fn zeroize(&mut self) {
        self.status = 0;
        self.content_type.zeroize();
        self.content_length = None;
        self.redirect_location.zeroize();
        self.body.zeroize();
        self.body.clear();
        self.peer_address = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    }
}

impl Drop for DidWebHttpResponse {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidWebHttpResponse {}

include!("generated/resolution_result_api.rs");

impl core::fmt::Debug for DidWebResolutionResult {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidWebResolutionResult(<redacted>)")
    }
}

include!("generated/resolution_methods_api.rs");

fn resolve_did_web_document_impl(
    network: &dyn DidWebNetworkResolver,
    destination_policy: &dyn DidWebDestinationPolicy,
    cancellation: &dyn DidWebCancellation,
    did: &str,
    policy: DidWebResolutionPolicy,
) -> Result<DidWebResolutionResult, DidWebError> {
    resolve_document(network, destination_policy, cancellation, did, policy, None)
}

fn resolve_did_web_document_with_json_ld_processor_impl(
    network: &dyn DidWebNetworkResolver,
    destination_policy: &dyn DidWebDestinationPolicy,
    cancellation: &dyn DidWebCancellation,
    did: &str,
    policy: DidWebResolutionPolicy,
    processor: &dyn DidWebJsonLdProcessor,
) -> Result<DidWebResolutionResult, DidWebError> {
    resolve_document(
        network,
        destination_policy,
        cancellation,
        did,
        policy,
        Some(processor),
    )
}

fn resolve_document(
    network: &dyn DidWebNetworkResolver,
    destination_policy: &dyn DidWebDestinationPolicy,
    cancellation: &dyn DidWebCancellation,
    did: &str,
    policy: DidWebResolutionPolicy,
    processor: Option<&dyn DidWebJsonLdProcessor>,
) -> Result<DidWebResolutionResult, DidWebError> {
    let identifier = parse_did_web(did)?;
    let initial_url = did_web_document_url(identifier.as_str())?;
    let mut current_url = parse_https_url(&initial_url)?;
    let mut visited = vec![current_url.as_str().to_owned()];
    let mut redirect_count = 0u8;

    loop {
        ensure_not_cancelled(cancellation)?;
        let domain = current_url
            .host_str()
            .ok_or(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation))?;
        let port = current_url.port().unwrap_or(HTTPS_DEFAULT_PORT);
        let addresses = network.resolve_dns(domain, port, policy.dns_timeout)?;
        validate_addresses(destination_policy, domain, &addresses)?;
        ensure_not_cancelled(cancellation)?;

        let response = network.get_https(DidWebHttpRequest {
            url: &current_url,
            domain,
            port,
            approved_addresses: &addresses,
            connect_timeout: policy.connect_timeout,
            request_timeout: policy.request_timeout,
            max_response_bytes: policy.document_limits.max_bytes,
        })?;
        ensure_not_cancelled(cancellation)?;
        if !addresses.contains(&response.peer_address) {
            return Err(DidWebError::new(DidWebErrorReason::DnsRebindingDetected));
        }

        if response.status == HTTP_STATUS_OK {
            return finish_resolution(identifier, response, redirect_count, policy, processor);
        }
        if !REDIRECT_STATUSES.contains(&response.status) {
            return Err(DidWebError::new(DidWebErrorReason::HttpStatusRejected));
        }
        if redirect_count >= policy.max_redirects {
            return Err(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation));
        }
        let location = response
            .redirect_location
            .as_deref()
            .ok_or(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation))?;
        let next_url = parse_https_url(location)?;
        if visited.iter().any(|url| url == next_url.as_str()) {
            return Err(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation));
        }
        visited.push(next_url.as_str().to_owned());
        redirect_count = redirect_count
            .checked_add(1)
            .ok_or(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation))?;
        current_url = next_url;
    }
}

fn finish_resolution(
    identifier: DidWebIdentifier,
    response: DidWebHttpResponse,
    redirect_count: u8,
    policy: DidWebResolutionPolicy,
    processor: Option<&dyn DidWebJsonLdProcessor>,
) -> Result<DidWebResolutionResult, DidWebError> {
    if response.redirect_location.is_some() {
        return Err(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation));
    }
    if response.body.len() > policy.document_limits.max_bytes
        || response.content_length.is_some_and(|length| {
            usize::try_from(length)
                .map(|value| value > policy.document_limits.max_bytes)
                .unwrap_or(true)
        })
    {
        return Err(DidWebError::new(DidWebErrorReason::ResponseTooLarge));
    }
    let media_type = parse_media_type(response.content_type.as_deref())?;
    let document = match processor {
        Some(processor) => parse_and_validate_did_web_document_with_json_ld_processor(
            &identifier,
            response.body.as_slice(),
            policy.document_limits,
            processor,
        )?,
        None => parse_and_validate_did_web_document(
            &identifier,
            response.body.as_slice(),
            policy.document_limits,
        )?,
    };
    Ok(DidWebResolutionResult {
        document,
        media_type,
        redirect_count,
    })
}

fn parse_https_url(value: &str) -> Result<Url, DidWebError> {
    let url = Url::parse(value)
        .map_err(|_| DidWebError::new(DidWebErrorReason::RedirectPolicyViolation))?;
    if url.scheme() != "https" {
        return Err(DidWebError::new(DidWebErrorReason::HttpsRequired));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
        || url
            .host_str()
            .is_some_and(|host| host.parse::<IpAddr>().is_ok())
        || url.query().is_some()
        || url.fragment().is_some()
        || url.as_str() != value
    {
        return Err(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation));
    }
    let host = url
        .host_str()
        .ok_or(DidWebError::new(DidWebErrorReason::RedirectPolicyViolation))?;
    let synthetic_did = if let Some(port) = url.port() {
        let mut did = String::from("did:web:");
        did.push_str(host);
        did.push_str("%3A");
        did.push_str(&port.to_string());
        did
    } else {
        let mut did = String::from("did:web:");
        did.push_str(host);
        did
    };
    parse_did_web(&synthetic_did)
        .map_err(|_| DidWebError::new(DidWebErrorReason::RedirectPolicyViolation))?;
    Ok(url)
}

fn validate_addresses(
    destination_policy: &dyn DidWebDestinationPolicy,
    domain: &str,
    addresses: &[IpAddr],
) -> Result<(), DidWebError> {
    if addresses.is_empty() {
        return Err(DidWebError::new(DidWebErrorReason::DnsResolutionFailed));
    }
    if addresses
        .iter()
        .any(|address| !is_public_unicast(*address) || !destination_policy.allows(domain, *address))
    {
        return Err(DidWebError::new(DidWebErrorReason::DestinationDenied));
    }
    Ok(())
}

fn ensure_not_cancelled(cancellation: &dyn DidWebCancellation) -> Result<(), DidWebError> {
    if cancellation.is_cancelled() {
        Err(DidWebError::new(DidWebErrorReason::Cancelled))
    } else {
        Ok(())
    }
}

/// Parse a response media type per RFC 9110: type, subtype, and parameter
/// names and the charset value are case-insensitive, and optional whitespace
/// may surround `;` and `=`. Only a UTF-8 `charset` parameter is accepted.
fn parse_media_type(value: Option<&str>) -> Result<DidWebMediaType, DidWebError> {
    let value = value.ok_or(DidWebError::new(DidWebErrorReason::UnsupportedMediaType))?;
    let mut parts = value.split(';');
    let base = parts
        .next()
        .ok_or(DidWebError::new(DidWebErrorReason::UnsupportedMediaType))?
        .trim()
        .to_ascii_lowercase();
    for parameter in parts {
        let (name, parameter_value) = parameter
            .split_once('=')
            .ok_or(DidWebError::new(DidWebErrorReason::UnsupportedMediaType))?;
        let parameter_value = parameter_value.trim();
        let parameter_value = parameter_value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(parameter_value);
        if !name.trim().eq_ignore_ascii_case("charset")
            || !parameter_value.eq_ignore_ascii_case("utf-8")
        {
            return Err(DidWebError::new(DidWebErrorReason::UnsupportedMediaType));
        }
    }
    match base.as_str() {
        "application/did+json" => Ok(DidWebMediaType::ApplicationDidJson),
        "application/did+ld+json" => Ok(DidWebMediaType::ApplicationDidLdJson),
        "application/json" => Ok(DidWebMediaType::ApplicationJson),
        _ => Err(DidWebError::new(DidWebErrorReason::UnsupportedMediaType)),
    }
}

fn is_public_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _d] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && matches!((b, c), (31, 196) | (52, 193) | (175, 48)))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments @ [first, second, third, ..] = address.segments();
    let is_global_unicast = (first & 0xe000) == 0x2000;
    let is_documentation = first == 0x2001 && second == 0x0db8;
    // Transition and special-purpose prefixes embed or tunnel to IPv4 (or are
    // not globally routable) and would bypass the IPv4 destination checks:
    // 6to4 2002::/16, Teredo 2001::/32, benchmarking 2001:2::/48, and
    // ORCHID/ORCHIDv2 2001:10::/28 and 2001:20::/28.
    let is_6to4 = first == 0x2002;
    let is_teredo = first == 0x2001 && second == 0x0000;
    let is_benchmarking = first == 0x2001 && second == 0x0002 && third == 0;
    let is_orchid = first == 0x2001 && matches!(second & 0xfff0, 0x0010 | 0x0020);
    let is_amt = first == 0x2001 && second == 0x0003;
    let is_deprecated_eid = first == 0x2001 && second == 0x0005;
    let is_pcp_anycast = segments == [0x2001, 0x0001, 0, 0, 0, 0, 0, 1];
    let is_as112 = first == 0x2001 && second == 0x0004 && third == 0x0112;
    let is_as112_v6 = first == 0x2620 && second == 0x004f && third == 0x8000;
    let is_documentation_2 = first == 0x3fff && second & 0xf000 == 0;
    let is_nat64 =
        (first == 0x0064 && second == 0xff9b && matches!(segments, [_, _, 0, 0, 0, 0, ..]))
            || (first == 0x0064 && second == 0xff9b && third == 1);
    is_global_unicast
        && !is_documentation
        && !is_6to4
        && !is_teredo
        && !is_benchmarking
        && !is_orchid
        && !is_amt
        && !is_deprecated_eid
        && !is_pcp_anycast
        && !is_as112
        && !is_as112_v6
        && !is_documentation_2
        && !is_nat64
}
