// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

mod service_identifiers;

include!("generated/model_symbols_api.rs");

include!("generated/model_models_api.rs");

include!("generated/model_methods_api.rs");

impl TslTimestamp {
    pub(crate) fn new(unix_seconds: i64, nanosecond: u32) -> Self {
        Self {
            unix_seconds,
            nanosecond,
        }
    }

    fn unix_seconds_impl(self) -> i64 {
        self.unix_seconds
    }

    fn nanosecond_impl(self) -> u32 {
        self.nanosecond
    }
}

impl TslUri {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    fn as_str_impl(&self) -> &str {
        &self.0
    }

    fn is_https_impl(&self) -> bool {
        url::Url::parse(&self.0).is_ok_and(|value| value.scheme().eq_ignore_ascii_case("https"))
    }

    fn origin_impl(&self) -> Option<TslOrigin> {
        TslOrigin::from_uri(&self.0)
    }
}

impl core::fmt::Debug for TslUri {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("TslUri(<redacted>)")
    }
}

impl TslOrigin {
    fn parse_impl(value: &str) -> Option<Self> {
        Self::from_uri(value)
    }

    fn from_uri(value: &str) -> Option<Self> {
        let parsed = url::Url::parse(value).ok()?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return None;
        }
        let origin = parsed.origin().ascii_serialization();
        if origin == "null" {
            return None;
        }
        Some(Self(origin))
    }
}

impl core::fmt::Debug for TslOrigin {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("TslOrigin(<redacted>)")
    }
}

impl TslMediaType {
    fn parse_impl(value: &str) -> Self {
        const MAX_CONTENT_TYPE_BYTES: usize = 128;
        if value.is_empty() || value.len() > MAX_CONTENT_TYPE_BYTES {
            return Self::Unsupported;
        }
        let essence = value.split(';').next().map(str::trim).unwrap_or_default();
        if essence.eq_ignore_ascii_case("application/vnd.etsi.tsl+xml") {
            Self::EtsiTrustedListXml
        } else if essence.eq_ignore_ascii_case("application/pdf") {
            Self::Pdf
        } else if essence.eq_ignore_ascii_case("application/xml") {
            Self::ApplicationXml
        } else if essence.eq_ignore_ascii_case("text/xml") {
            Self::TextXml
        } else {
            Self::Unsupported
        }
    }
}

impl core::fmt::Debug for LocalizedUri {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("LocalizedUri")
            .field("language", &self.language)
            .field("uri", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for TslPostalAddress {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TslPostalAddress")
            .field("language", &self.language)
            .field("country_code", &self.country_code)
            .field("address", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for TspRegistrationIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TspRegistrationIdentifier")
            .field("kind", &self.kind)
            .field("country_code", &self.country_code)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for LocalizedText {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("LocalizedText")
            .field("language", &self.language)
            .field("value", &"<redacted>")
            .finish()
    }
}

include!("model/define_qualifications.rs");

impl core::fmt::Debug for XmlDsigKeyValue {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rsa { .. } => formatter.write_str("XmlDsigKeyValue::Rsa(<redacted>)"),
            Self::Dsa { .. } => formatter.write_str("XmlDsigKeyValue::Dsa(<redacted>)"),
            Self::Ec { .. } => formatter.write_str("XmlDsigKeyValue::Ec(<redacted>)"),
        }
    }
}

mod digital_identity;
pub use digital_identity::{
    PkiServiceDigitalIdentity, ServiceDigitalIdentity, TslNonPkiIdentifier,
};

include!("model/records.rs");
