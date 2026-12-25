// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{BasicConstraints, CertificateProfile, KeyUsage, QcStatements};

include!("generated/describe_certificate_models_api.rs");

impl core::fmt::Debug for X509Certificate {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("X509Certificate")
            .field("der", &"<redacted>")
            .field("subject", &"<redacted>")
            .field("issuer", &"<redacted>")
            .field("subject_der", &"<redacted>")
            .field("issuer_der", &"<redacted>")
            .field("serial", &"<redacted>")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("spki_der", &"<redacted>")
            .field("signature_algorithm_oid", &self.signature_algorithm_oid)
            .field("basic_constraints", &self.basic_constraints)
            .field("key_usage", &self.key_usage)
            .field("extended_key_usage", &"<redacted>")
            .field("subject_key_identifier", &"<redacted>")
            .field("authority_key_identifier", &"<redacted>")
            .field("san_dns", &"<redacted>")
            .field("san_ip", &"<redacted>")
            .field("certificate_policies", &"<redacted>")
            .field("qc_statements", &"<redacted>")
            .field("profile", &self.profile)
            .finish()
    }
}

include!("generated/describe_certificate_methods_api.rs");

impl X509Certificate {
    fn projections_impl(
        &self,
    ) -> Result<crate::projections::CertificateProjections<'_>, crate::projections::ProjectionError>
    {
        crate::projections::project_certificate(&self.der)
    }
}
