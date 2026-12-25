// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/records_models_api.rs");

include!("generated/records_providers_api.rs");

impl TrustedList {

    fn services_impl(&self) -> impl Iterator<Item = &TrustService> {
        self.providers
            .iter()
            .flat_map(|provider| provider.services.iter())
    }
}

impl core::fmt::Debug for TrustedList {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TrustedList")
            .field("version", &self.version)
            .field("sequence_number", &self.sequence_number)
            .field("name", &"<redacted>")
            .field("pointers", &"<redacted>")
            .field("providers", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for TslPointer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TslPointer")
            .field("url", &"<redacted>")
            .field("tsl_type", &"<redacted>")
            .field("territory", &self.territory)
            .field("media_type", &self.media_type)
            .field("scheme_operator_names", &"<redacted>")
            .field("scheme_type_community_rules", &"<redacted>")
            .field("digital_identities", &"<redacted>")
            .finish()
    }
}

impl TslPointer {

    fn certificates_der_impl(&self) -> impl Iterator<Item = &[u8]> {
        self.digital_identities
            .iter()
            .flat_map(|identity| identity.certificates_der().iter().map(Vec::as_slice))
    }
}

include!("generated/records_methods_api.rs");

impl TrustService {
    fn certificates_der_impl(&self) -> &[Vec<u8>] {
        self.digital_identity.certificates_der()
    }
}

impl core::fmt::Debug for TrustService {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TrustService")
            .field("service_type", &self.service_type)
            .field("status", &self.status)
            .field("service_names", &"<redacted>")
            .field("digital_identity", &"<redacted>")
            .field("history", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for TrustServiceProvider {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TrustServiceProvider")
            .field("registration_identifiers", &"<redacted>")
            .field("names", &"<redacted>")
            .field("trade_names", &"<redacted>")
            .field("address", &"<redacted>")
            .field("information_uris", &"<redacted>")
            .field("services", &"<redacted>")
            .finish()
    }
}
