// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    CatalogueIdentifierLayout, RegisteredCatalogueIdentifier,
};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

const MAX_NAMESPACE_BYTES: usize = 2_048;
const MAX_COMPONENT_BYTES: usize = 128;
const ENCODE_URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Failure to project a registered TS11 identifier into the configured URI layout.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CatalogueIdentifierError {
    /// The explicit layout does not match a supported namespace scheme.
    #[error("unsupported attribute catalogue identifier layout")]
    Layout,
    /// The identifier namespace is malformed or exceeds the profile bound.
    #[error("invalid attribute catalogue identifier namespace")]
    Namespace,
    /// A local identifier or version is empty, ambiguous, or too large.
    #[error("invalid attribute catalogue identifier component")]
    Component,
}

/// Compose an exact identifier from registered namespace, local identifier and version.
///
/// Select the layout declared by the registration profile. TS11 specifies the
/// three components and permits the catalogue to designate how they form a URI.
pub fn compose_catalogue_identifier(
    components: &RegisteredCatalogueIdentifier,
) -> Result<Zeroizing<String>, CatalogueIdentifierError> {
    use CatalogueIdentifierError as Error;

    let namespace = components.namespace_uri.as_ref();
    if namespace.is_empty() || namespace.len() > MAX_NAMESPACE_BYTES {
        return Err(Error::Namespace);
    }
    let parsed = Url::parse(namespace).map_err(|_| Error::Namespace)?;
    let canonical_namespace = parsed.as_str() == namespace
        || (parsed.scheme() == "https"
            && parsed.path() == "/"
            && parsed.as_str().strip_suffix('/') == Some(namespace));
    if !canonical_namespace
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(Error::Namespace);
    }
    let delimiter = match (components.layout.as_known(), parsed.scheme()) {
        (Some(CatalogueIdentifierLayout::HttpsLocalThenVersion), "https")
            if parsed.host().is_some() && !namespace.ends_with("//") =>
        {
            '/'
        }
        (Some(CatalogueIdentifierLayout::UrnLocalThenVersion), "urn")
            if valid_urn_namespace(parsed.path()) =>
        {
            ':'
        }
        _ => return Err(Error::Layout),
    };
    // A namespace ending in a path separator already provides the first delimiter.
    let namespace = namespace.strip_suffix(delimiter).unwrap_or(namespace);
    let local = encode_component(components.local_identifier.as_ref())?;
    let version = encode_component(components.version.as_ref())?;
    let capacity = namespace
        .len()
        .checked_add(local.len())
        .and_then(|value| value.checked_add(version.len()))
        .and_then(|value| value.checked_add(2))
        .ok_or(Error::Component)?;
    let mut output = Zeroizing::new(String::with_capacity(capacity));
    output.push_str(namespace);
    output.push(delimiter);
    output.push_str(&local);
    output.push(delimiter);
    output.push_str(&version);
    Ok(output)
}

fn valid_urn_namespace(path: &str) -> bool {
    path.split_once(':').is_some_and(|(nid, nss)| {
        (2..=32).contains(&nid.len())
            && nid
                .bytes()
                .all(|value| value.is_ascii_alphanumeric() || value == b'-')
            && !nid.starts_with('-')
            && !nid.ends_with('-')
            && !nss.is_empty()
            && !nss.ends_with(':')
            && !nss.chars().any(char::is_whitespace)
    })
}

fn encode_component(component: &str) -> Result<Zeroizing<String>, CatalogueIdentifierError> {
    if component.trim() != component
        || component.is_empty()
        || component.len() > MAX_COMPONENT_BYTES
        || component.chars().any(char::is_control)
        || matches!(component, "." | "..")
    {
        return Err(CatalogueIdentifierError::Component);
    }
    let encoded = utf8_percent_encode(component, ENCODE_URI_COMPONENT);
    Ok(Zeroizing::new(encoded.to_string()))
}
