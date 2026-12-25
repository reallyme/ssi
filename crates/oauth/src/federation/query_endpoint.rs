// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::borrow::Cow;

use iri_string::types::UriStr;
use zeroize::{Zeroize, Zeroizing};

use crate::guard_parsed_url::ParsedUrlOwner;
use crate::validation::{validate_public_https_url, MAX_TOKEN_BYTES};
use crate::{OauthError, OauthResult, Reason};

pub(super) fn query_separator(
    endpoint: &str,
    reserved_parameters: &[&str],
) -> OauthResult<&'static str> {
    validate_public_https_url(endpoint)?;
    let source = UriStr::new(endpoint).map_err(|_| invalid())?;
    let original_path = source.path_str();
    let owner = ParsedUrlOwner::parse(endpoint)?;
    let parsed = owner.as_url()?;
    if parsed.fragment().is_some()
        || (parsed.path() != original_path && !(original_path.is_empty() && parsed.path() == "/"))
    {
        return Err(invalid());
    }

    // The advertised query can carry routing parameters but cannot compete
    // with an operation's own fields, including percent-encoded aliases.
    for (key, value) in parsed.query_pairs() {
        let reserved = reserved_parameters.contains(&key.as_ref());
        if let Cow::Owned(mut key) = key {
            key.zeroize();
        }
        if let Cow::Owned(mut value) = value {
            value.zeroize();
        }
        if reserved {
            return Err(invalid());
        }
    }
    Ok(match parsed.query() {
        Some("") => "",
        Some(_) => "&",
        None => "?",
    })
}

/// Encode straight into the previously reserved wiping buffer. Any change
/// to the query shape that exceeds the budget must fail before reallocation
/// can retire a buffer containing a partial identifier.
pub(super) fn append_pair(query: &mut String, name: &str, value: &str) -> OauthResult<()> {
    use url::form_urlencoded::byte_serialize;

    let separator = if query.is_empty() { "" } else { "&" };
    let components = core::iter::once(separator)
        .chain(byte_serialize(name.as_bytes()))
        .chain(core::iter::once("="))
        .chain(byte_serialize(value.as_bytes()));
    for component in components {
        let end = query
            .len()
            .checked_add(component.len())
            .ok_or_else(invalid)?;
        if end > query.capacity() || end > MAX_TOKEN_BYTES {
            return Err(invalid());
        }
        query.push_str(component);
    }
    Ok(())
}

pub(super) fn append_query(
    endpoint: &str,
    separator: &str,
    query: &str,
) -> OauthResult<Zeroizing<String>> {
    if query.is_empty() {
        return Ok(Zeroizing::new(endpoint.to_owned()));
    }
    let size = endpoint
        .len()
        .checked_add(separator.len())
        .and_then(|length| length.checked_add(query.len()))
        .filter(|length| *length <= MAX_TOKEN_BYTES)
        .ok_or_else(invalid)?;
    let mut url = Zeroizing::new(String::new());
    url.try_reserve_exact(size)
        .map_err(|_| crate::error::OauthError::new(crate::error::Reason::InvalidUrl))?;
    url.push_str(endpoint);
    url.push_str(separator);
    url.push_str(query);
    Ok(url)
}

fn invalid() -> OauthError {
    OauthError::new(Reason::InvalidUrl)
}

#[cfg(test)]
mod tests;
