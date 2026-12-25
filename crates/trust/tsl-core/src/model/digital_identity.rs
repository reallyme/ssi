// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::XmlDsigKeyValue;

include!("generated/digital_identity_models_api.rs");

include!("generated/digital_identity_methods_api.rs");

impl PkiServiceDigitalIdentity {
    fn subject_public_key_info_der_impl(&self) -> Option<&[u8]> {
        (!self.subject_public_key_info_der.is_empty())
            .then_some(self.subject_public_key_info_der.as_slice())
    }

    const fn is_certificate_authority_impl(&self) -> bool {
        self.certificate_authority
    }
}

impl core::fmt::Debug for PkiServiceDigitalIdentity {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PkiServiceDigitalIdentity")
            .field("certificates_der", &"<redacted>")
            .field("subject_name", &"<redacted>")
            .field("key_value", &"<redacted>")
            .field("subject_key_identifier", &"<redacted>")
            .field("subject_public_key_info_der", &"<redacted>")
            .field("certificate_authority", &self.certificate_authority)
            .finish()
    }
}

impl TslNonPkiIdentifier {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    fn as_str_impl(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for TslNonPkiIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("TslNonPkiIdentifier(<redacted>)")
    }
}

impl core::fmt::Debug for ServiceDigitalIdentity {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pki(_) => formatter.write_str("ServiceDigitalIdentity::Pki(<redacted>)"),
            Self::NonPki(_) => formatter.write_str("ServiceDigitalIdentity::NonPki(<redacted>)"),
        }
    }
}

impl ServiceDigitalIdentity {
    fn certificates_der_impl(&self) -> &[Vec<u8>] {
        match self {
            Self::Pki(identity) => &identity.certificates_der,
            Self::NonPki(_) => &[],
        }
    }

    fn subject_key_identifier_impl(&self) -> Option<&[u8]> {
        match self {
            Self::Pki(identity) => identity.subject_key_identifier.as_deref(),
            Self::NonPki(_) => None,
        }
    }
}
