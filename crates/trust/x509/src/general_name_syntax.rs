// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrowed syntax checks; certificate profile and service policy remain external.

use thiserror::Error;

mod validate_certificate_uri;
pub use validate_certificate_uri::validate_certificate_general_name_uri;

pub use reallyme_ssi_proto::generated::proto::identity::trust::v1::GeneralNameSyntaxErrorReason;

use crate::MAX_X509_CERTIFICATE_DER_BYTES;

const MAX_MAILBOX_LOCAL_BYTES: usize = 64;
const MAX_MAILBOX_DOMAIN_BYTES: usize = 255;
const MAX_DNS_LABEL_BYTES: usize = 63;
const IPV4_COMPONENTS: u8 = 4;
const MAX_IPV4_COMPONENT_BYTES: usize = 3;
const MAX_IPV6_TEXT_BYTES: usize = 45;
const IPV6_URI_PREFIX: &str = "x://[";
const IPV6_URI_SUFFIX: &str = "]";

/// Fixed, allocation-free syntax failure without input or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("certificate GeneralName syntax rejected")]
pub struct GeneralNameSyntaxError {
    reason: GeneralNameSyntaxErrorReason,
}

impl GeneralNameSyntaxError {
    /// Schema-defined rejection reason, without identifying context.
    #[must_use]
    pub const fn reason(self) -> GeneralNameSyntaxErrorReason {
        self.reason
    }
}

/// Validate a non-relative RFC 3986 URI without normalizing or owning its text.
///
/// This checks generic URI syntax and the nonempty scheme-specific part
/// required by RFC 5280 §4.2.1.6. Scheme-specific restrictions, authority-host
/// profile rules, reachability, and service ownership remain caller policy.
pub fn validate_general_name_uri(value: &str) -> Result<(), GeneralNameSyntaxError> {
    parse_general_name_uri(value).map(|_| ())
}

fn parse_general_name_uri(
    value: &str,
) -> Result<&iri_string::types::UriStr, GeneralNameSyntaxError> {
    let invalid = error(GeneralNameSyntaxErrorReason::InvalidUri);
    check_size(value)?;
    if !value.is_ascii()
        || value
            .split_once(':')
            .is_none_or(|(_, part)| part.split('#').next().is_none_or(str::is_empty))
    {
        return Err(invalid);
    }
    // The parser's borrowed, allocation-free configuration validates the
    // caller's text. It neither copies identifying components nor
    // repairs escaping or normalizes the received identifier.
    iri_string::types::UriStr::new(value).map_err(|_| invalid)
}

/// Validate an ASCII RFC 5280 rfc822Name using RFC 2821 §4.1.2 Mailbox syntax.
///
/// Display names, comments, source routes, and enclosing angle brackets are
/// not Mailbox values. Original case and quoting remain unchanged. Unknown
/// standardized address-literal tags return an explicit unsupported reason.
pub fn validate_general_name_mailbox(value: &str) -> Result<(), GeneralNameSyntaxError> {
    let invalid = error(GeneralNameSyntaxErrorReason::InvalidMailbox);
    check_size(value)?;
    if !value.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
        return Err(invalid);
    }
    let (local, domain) = value.rsplit_once('@').ok_or(invalid)?;
    if local.len() > MAX_MAILBOX_LOCAL_BYTES
        || domain.len() > MAX_MAILBOX_DOMAIN_BYTES
        || !valid_local(local)
    {
        return Err(invalid);
    }
    if let Some(literal) = domain
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
    {
        if let Some((kind, address)) = literal.split_once(':') {
            if kind.eq_ignore_ascii_case("IPv6") {
                return validate_ipv6_literal(address);
            }
            if dns_label(kind)
                && !address.is_empty()
                && address
                    .bytes()
                    .all(|byte| (33..=126).contains(&byte) && !matches!(byte, b'[' | b']' | b'\\'))
            {
                return Err(error(
                    GeneralNameSyntaxErrorReason::UnsupportedAddressLiteral,
                ));
            }
            return Err(invalid);
        }
        return if ipv4_literal(literal) {
            Ok(())
        } else {
            Err(invalid)
        };
    }
    // RFC 2821's Domain production requires at least one dot and LDH labels.
    if !domain.contains('.') || !domain.split('.').all(dns_label) {
        return Err(invalid);
    }
    Ok(())
}

fn validate_ipv6_literal(address: &str) -> Result<(), GeneralNameSyntaxError> {
    let invalid = error(GeneralNameSyntaxErrorReason::InvalidMailbox);
    if address.len() > MAX_IPV6_TEXT_BYTES
        || address
            .as_bytes()
            .first()
            .is_none_or(|byte| !byte.is_ascii_hexdigit() && *byte != b':')
        || !address.contains(':')
    {
        return Err(invalid);
    }
    let length = IPV6_URI_PREFIX
        .len()
        .checked_add(address.len())
        .and_then(|length| length.checked_add(IPV6_URI_SUFFIX.len()))
        .ok_or(invalid)?;
    // Reuse the URI grammar for IPv6 instead of introducing another address
    // parser. One exact wiping allocation owns the temporary URI spelling.
    let mut uri = zeroize::Zeroizing::new(String::with_capacity(length));
    uri.push_str(IPV6_URI_PREFIX);
    uri.push_str(address);
    uri.push_str(IPV6_URI_SUFFIX);
    iri_string::types::UriStr::new(uri.as_str())
        .map(|_| ())
        .map_err(|_| invalid)
}

fn check_size(value: &str) -> Result<(), GeneralNameSyntaxError> {
    if value.len() > MAX_X509_CERTIFICATE_DER_BYTES {
        Err(error(GeneralNameSyntaxErrorReason::InputTooLarge))
    } else {
        Ok(())
    }
}

fn valid_local(local: &str) -> bool {
    if let Some(quoted) = local
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
    {
        let mut escaped = false;
        for byte in quoted.bytes() {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                return false;
            }
        }
        return !escaped;
    }
    local.split('.').all(|atom| {
        !atom.is_empty()
            && atom.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'/'
                            | b'='
                            | b'?'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'{'
                            | b'|'
                            | b'}'
                            | b'~'
                    )
            })
    })
}

fn dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DNS_LABEL_BYTES
        && label
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn ipv4_literal(value: &str) -> bool {
    let mut count = 0_u8;
    for component in value.split('.') {
        let Some(next) = count
            .checked_add(1)
            .filter(|count| *count <= IPV4_COMPONENTS)
        else {
            return false;
        };
        count = next;
        if component.is_empty() || component.len() > MAX_IPV4_COMPONENT_BYTES {
            return false;
        }
        let mut number = 0_u16;
        for byte in component.bytes() {
            let Some(digit) = byte.checked_sub(b'0').filter(|digit| *digit <= 9) else {
                return false;
            };
            let Some(next) = number
                .checked_mul(10)
                .and_then(|value| value.checked_add(u16::from(digit)))
            else {
                return false;
            };
            number = next;
        }
        if number > u16::from(u8::MAX) {
            return false;
        }
    }
    count == IPV4_COMPONENTS
}

const fn error(reason: GeneralNameSyntaxErrorReason) -> GeneralNameSyntaxError {
    GeneralNameSyntaxError { reason }
}
