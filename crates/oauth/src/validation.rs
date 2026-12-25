// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared OAuth validation helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use reallyme_jose::api::contract::JoseExternalJwsAlgorithm;
use reallyme_jose::jws::{compact_jws_signing_parts, external_jws_algorithm};
use url::{Host, Url};

use crate::error::{OauthError, OauthResult, Reason};

include!("generated/validation_symbols_api.rs");

include!("generated/validation_operations_api.rs");

fn validate_token_impl(value: &str) -> OauthResult<()> {
    if value.len() > MAX_TOKEN_BYTES
        || value.trim().is_empty()
        || value.chars().any(char::is_control)
    {
        return Err(OauthError::new(Reason::InvalidString));
    }
    Ok(())
}

fn validate_asymmetric_jose_alg_impl(alg: &str) -> OauthResult<()> {
    let selected = external_jws_algorithm(alg).map_err(|error| {
        let context = OauthError::new(Reason::InvalidString);
        OauthError::with_upstream(
            context.reason(),
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                context.into(),
            ),
        )
    })?;
    // JOSE's provider contract also supports symmetric MACs. OAuth proof and
    // attestation boundaries require an asymmetric signature independently of
    // which additional providers the shared library makes available.
    if matches!(
        selected,
        JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_ES256
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_ES384
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_ES512
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_ES256K
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_EDDSA
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_PS256
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_PS384
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_PS512
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_RS256
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_RS384
            | JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_RS512
    ) {
        Ok(())
    } else {
        Err(OauthError::new(Reason::InvalidString))
    }
}

fn validate_compact_jwt_impl(value: &str) -> OauthResult<()> {
    validate_token(value)?;
    if value.len() > MAX_COMPACT_JWT_BYTES {
        return Err(OauthError::new(Reason::InvalidString));
    }
    compact_jws_signing_parts(value)
        .map(|_| ())
        .map_err(|error| {
            let context = OauthError::new(Reason::InvalidString);
            OauthError::with_upstream(
                context.reason(),
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                    error.reason(),
                    context.into(),
                ),
            )
        })
}

fn validate_https_url_impl(value: &str, allow_loopback_http: bool) -> OauthResult<()> {
    validate_token(value)?;
    // WHATWG URL parsing treats a backslash as a path separator for special
    // schemes. Reject it before parsing so adapters never fetch a different
    // host than a human reading the stored OAuth endpoint would infer.
    if value.as_bytes().contains(&b'\\') {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    let owner = crate::guard_parsed_url::ParsedUrlOwner::parse(value)?;
    let url = owner.as_url()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.host().is_none()
        || url.fragment().is_some()
    {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if allow_loopback_http && is_loopback(url) => Ok(()),
        _ => Err(OauthError::new(Reason::InvalidUrl)),
    }
}

fn validate_issuer_identifier_impl(value: &str) -> OauthResult<()> {
    validate_public_https_url(value)?;
    let owner = crate::guard_parsed_url::ParsedUrlOwner::parse(value)?;
    let url = owner.as_url()?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    Ok(())
}

fn validate_optional_string_list_impl(values: &Option<Vec<String>>) -> OauthResult<()> {
    if let Some(items) = values {
        if items.is_empty() {
            return Err(OauthError::new(Reason::MissingRequiredValue));
        }
        for item in items {
            validate_token(item)?;
        }
    }
    Ok(())
}

fn validate_optional_https_url_impl(value: &Option<String>) -> OauthResult<()> {
    if let Some(url) = value {
        validate_https_url(url, false)?;
    }
    Ok(())
}

/// Validate an HTTPS endpoint whose literal host cannot target a local or
/// special-purpose address. DNS names still require address pinning by the
/// HTTP adapter immediately before connection.
pub(crate) fn validate_public_https_url(value: &str) -> OauthResult<()> {
    validate_https_url(value, false)?;
    let owner = crate::guard_parsed_url::ParsedUrlOwner::parse(value)?;
    let url = owner.as_url()?;
    match url.host() {
        Some(Host::Ipv4(address)) if !is_public_ip(IpAddr::V4(address)) => {
            Err(OauthError::new(Reason::InvalidUrl))
        }
        Some(Host::Ipv6(address)) if !is_public_ip(IpAddr::V6(address)) => {
            Err(OauthError::new(Reason::InvalidUrl))
        }
        Some(Host::Domain(domain)) if is_localhost_name(domain) => {
            Err(OauthError::new(Reason::InvalidUrl))
        }
        Some(_) => Ok(()),
        None => Err(OauthError::new(Reason::InvalidUrl)),
    }
}

pub(crate) fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, third, fourth] = address.octets();
            !(first == 0
                || address.is_unspecified()
                || address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_broadcast()
                || address.is_documentation()
                || (first == 100 && (64..=127).contains(&second))
                || (first == 192 && second == 0 && third == 0 && !matches!(fourth, 9 | 10))
                || (first == 192 && second == 88 && third == 99)
                || (first == 192 && matches!((second, third), (31, 196) | (52, 193) | (175, 48)))
                || (first == 198 && (second == 18 || second == 19))
                || first >= 240)
        }
        IpAddr::V6(address) => {
            let segments @ [first, second, third, ..] = address.segments();
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            if let Some(translated) = ipv4_translated_address(segments) {
                return is_public_ip(IpAddr::V4(translated));
            }
            let ipv4_compatible = matches!(segments, [0, 0, 0, 0, 0, 0, ..]);
            let nat64_well_known =
                first == 0x0064 && second == 0xff9b && matches!(segments, [_, _, 0, 0, 0, 0, ..]);
            let nat64_local_use = first == 0x0064 && second == 0xff9b && third == 0x0001;
            let discard_only = first == 0x0100 && matches!(segments, [_, 0, 0, 0, ..]);
            let orchid = first == 0x2001 && matches!(second & 0xfff0, 0x0010 | 0x0020);
            let global_unicast = (first & 0xe000) == 0x2000;
            let amt = first == 0x2001 && second == 0x0003;
            let deprecated_eid = first == 0x2001 && second == 0x0005;
            let pcp_anycast = segments == [0x2001, 0x0001, 0, 0, 0, 0, 0, 1];
            let as112 = first == 0x2001 && second == 0x0004 && third == 0x0112;
            let as112_v6 = first == 0x2620 && second == 0x004f && third == 0x8000;
            global_unicast
                && !(address.is_unspecified()
                    || address.is_loopback()
                    || address.is_multicast()
                    || ipv4_compatible
                    || nat64_well_known
                    || nat64_local_use
                    || discard_only
                    || orchid
                    || amt
                    || deprecated_eid
                    || pcp_anycast
                    || as112
                    || as112_v6
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80
                    || (first & 0xffc0) == 0xfec0
                    || (first == 0x2001 && second == 0)
                    || (first == 0x2001 && second == 0x0002 && third == 0)
                    || (first == 0x2001 && second == 0x0db8)
                    || first == 0x2002
                    || (first == 0x3fff && second & 0xf000 == 0)
                    || first == 0x5f00)
        }
    }
}

fn is_localhost_name(domain: &str) -> bool {
    let canonical = domain.trim_end_matches('.');
    canonical.eq_ignore_ascii_case("localhost")
        || canonical.to_ascii_lowercase().ends_with(".localhost")
        || canonical.eq_ignore_ascii_case("localhost.localdomain")
        || canonical.eq_ignore_ascii_case("ip6-localhost")
        || canonical.eq_ignore_ascii_case("ip6-loopback")
}

fn ipv4_translated_address(segments: [u16; 8]) -> Option<Ipv4Addr> {
    let [0, 0, 0, 0, u16::MAX, 0, high, low] = segments else {
        return None;
    };
    let [first, second] = high.to_be_bytes();
    let [third, fourth] = low.to_be_bytes();
    Some(Ipv4Addr::new(first, second, third, fourth))
}

fn normalize_uri_without_query_or_fragment_impl(value: &str) -> OauthResult<String> {
    validate_token(value)?;
    // `Url` follows the WHATWG special-URL rules and treats a backslash as a
    // path separator. Reject the raw spelling before parsing so normalization
    // cannot turn an ambiguous authority into a different HTTPS target.
    if value.as_bytes().contains(&b'\\') {
        return Err(OauthError::new(Reason::InvalidUrl));
    }
    let owner = crate::guard_parsed_url::ParsedUrlOwner::parse(value)?;
    let url = owner.as_url()?;

    // WHATWG parsing already canonicalizes HTTPS hosts. RFC 9449 §4.3(9)
    // ignores query and fragment, so borrow that prefix of the canonical
    // serialization instead of invoking setters that copy its private buffer.
    // A literal '?' or '#' begins an omitted component of that serialization.
    let serialized = url.as_str();
    let end = serialized.find(['?', '#']).unwrap_or(serialized.len());
    let normalized = serialized
        .get(..end)
        .ok_or_else(|| OauthError::new(Reason::InvalidUrl))?;
    validate_https_url(normalized, false)?;
    Ok(normalized.to_owned())
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => address == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(address)) => address == Ipv6Addr::LOCALHOST,
        None => false,
    }
}
