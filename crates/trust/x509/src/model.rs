// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

mod chain;
mod describe_certificate;
mod key_identifier;
pub use chain::X509Chain;
pub use describe_certificate::X509Certificate;

include!("generated/model_symbols_api.rs");

include!("generated/model_models_api.rs");

include!("generated/model_methods_api.rs");

impl ObjectIdentifier {
    fn parse_impl(value: &str) -> Option<Self> {
        if value.is_empty()
            || value.len() > MAX_X509_OID_CHARS
            || value.starts_with('.')
            || value.ends_with('.')
            || value
                .split('.')
                .any(|arc| arc.is_empty() || !arc.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return None;
        }
        Some(Self(value.to_owned()))
    }

    fn as_str_impl(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for ObjectIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_tuple("ObjectIdentifier")
            .field(&self.0)
            .finish()
    }
}

impl core::fmt::Debug for NameAttributeValue {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Text(_) => formatter.write_str("Text(<redacted>)"),
            Self::Binary(_) => formatter.write_str("Binary(<redacted>)"),
        }
    }
}

impl core::fmt::Debug for OtherName {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OtherName")
            .field("type_id", &self.type_id)
            .field("value_der", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for SubjectAlternativeNames {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SubjectAlternativeNames")
            .field("uris", &"<redacted>")
            .field("email_addresses", &"<redacted>")
            .field("other_names", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for AuthorityAccessDescription {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthorityAccessDescription")
            .field("method", &self.method)
            .field("uri", &"<redacted>")
            .finish()
    }
}

include!("model/describe_algorithms.rs");
