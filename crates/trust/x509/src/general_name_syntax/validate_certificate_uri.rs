// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Optional RFC 5280 authority-host constraints over an original borrowed URI.

use super::{
    dns_label, error, ipv4_literal, parse_general_name_uri, validate_ipv6_literal,
    GeneralNameSyntaxError, GeneralNameSyntaxErrorReason,
};

// A DNS wire name is at most 255 octets, including label lengths and root.
// The corresponding dotted presentation has at most 253 bytes before its root dot.
const MAX_DNS_NAME_BYTES: usize = 253;

/// Validate an original absolute URI with the RFC 5280 §4.2.1.6 host profile.
///
/// An authority, when present, must contain a nonempty IPv4/IPv6 address or
/// fully qualified DNS host. Authority-free absolute URIs remain supported.
/// DNS labels use the RFC 1034/1123 host syntax; a trailing root dot is allowed.
/// This does not resolve names, approve schemes/endpoints, or enforce deployment
/// trust policy. All parsing borrows the received spelling without normalization.
pub fn validate_certificate_general_name_uri(value: &str) -> Result<(), GeneralNameSyntaxError> {
    let uri = parse_general_name_uri(value)?;
    let Some(authority) = uri.authority_components() else {
        return Ok(());
    };
    let host = authority.host();
    let invalid = error(GeneralNameSyntaxErrorReason::InvalidUriAuthority);
    if let Some(address) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        // IPvFuture and scoped addresses are not the IP address forms supported
        // by this certificate profile. Reuse the protected syntax adapter so
        // infrastructure identifiers never acquire an unguarded address copy.
        return validate_ipv6_literal(address).map_err(|_| invalid);
    }
    // Mailbox literals permit decimal leading zeroes; RFC 3986 IPv4 hosts do
    // not. Keep that distinction while borrowing the original components.
    if ipv4_literal(host)
        && host
            .split('.')
            .all(|component| component.len() == 1 || !component.starts_with('0'))
    {
        return Ok(());
    }
    let rooted = host.ends_with('.');
    let dns = host.strip_suffix('.').unwrap_or(host);
    if dns.is_empty()
        || dns.len() > MAX_DNS_NAME_BYTES
        || (!rooted && !dns.contains('.'))
        || !dns.split('.').all(dns_label)
        || !dns
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
    {
        return Err(invalid);
    }
    Ok(())
}
