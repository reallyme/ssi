// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lossless, bounded views of certificate names and distribution points.
//!
//! These views borrow the original DER, never the mutable legacy profile fields.
//! They do not authenticate a certificate or choose an application profile.

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod describe_access;
mod project_access;
mod project_certificate;
mod project_extensions;
mod project_name;
mod read_der;

pub use describe_access::{AccessDescriptionProjection, AuthorityInformationAccessProjection};
pub use project_certificate::project_certificate;

include!("generated/projections_symbols_api.rs");

include!("generated/projections_domain_api.rs");

include!("generated/projections_models_api.rs");

impl From<ProjectionErrorReason> for ProjectionError {
    fn from(reason: ProjectionErrorReason) -> Self {
        Self { reason }
    }
}

include!("generated/projections_methods_api.rs");

impl EncodedValue<'_> {
    fn encoding_impl(&self) -> AttributeEncoding {
        self.encoding
    }
    fn der_impl(&self) -> &[u8] {
        self.der
    }
    fn content_impl(&self) -> &[u8] {
        self.content
    }
}

impl core::fmt::Debug for EncodedValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncodedValue")
            .field("encoding", &self.encoding)
            .field("der", &"<redacted>")
            .finish()
    }
}

impl ProtectedNameText {
    fn as_str_impl(&self) -> &str {
        &self.0
    }
}
impl core::fmt::Debug for ProtectedNameText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProtectedNameText(<redacted>)")
    }
}

impl DecodedNameValue<'_> {
    fn text_impl(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Unicode(text) => Some(text.as_str()),
            Self::Unsupported => None,
        }
    }
}

impl core::fmt::Debug for DecodedNameValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecodedNameValue(<redacted>)")
    }
}

impl EncodedNameAttribute<'_> {
    fn oid_impl(&self) -> &EncodedValue<'_> {
        &self.oid
    }
    fn value_impl(&self) -> &EncodedValue<'_> {
        &self.value
    }
    fn decoded_impl(&self) -> &DecodedNameValue<'_> {
        &self.decoded
    }
}

impl EncodedRelativeName<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }
    fn attributes_impl(&self) -> &[EncodedNameAttribute<'_>] {
        &self.attributes
    }
}

impl EncodedDistinguishedName<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }
    fn rdns_impl(&self) -> &[EncodedRelativeName<'_>] {
        &self.rdns
    }
}

impl RedactedIa5<'_> {
    fn as_str_impl(&self) -> &str {
        self.0
    }
}
impl core::fmt::Debug for RedactedIa5<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ia5(<redacted>)")
    }
}

impl GeneralNameProjection<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }
    fn value_impl(&self) -> &GeneralNameValue<'_> {
        &self.value
    }
}

impl AlternativeNamesProjection<'_> {
    fn critical_impl(&self) -> bool {
        self.critical
    }
    fn names_impl(&self) -> &[GeneralNameProjection<'_>] {
        &self.names
    }
}

impl ReasonFlagsProjection<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }
    fn contains_impl(&self, bit: usize) -> bool {
        let Some(index) = bit.checked_div(8).and_then(|n| n.checked_add(1)) else {
            return false;
        };
        self.encoded
            .content
            .get(index)
            .is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0)
    }
}

impl CrlDistributionPointProjection<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }
    fn distribution_point_impl(&self) -> Option<&DistributionPointNameProjection<'_>> {
        self.name.as_ref()
    }
    fn reasons_impl(&self) -> Option<&ReasonFlagsProjection<'_>> {
        self.reasons.as_ref()
    }
    fn crl_issuer_impl(&self) -> Option<&[GeneralNameProjection<'_>]> {
        self.issuer.as_deref()
    }
}

impl CrlDistributionPointsProjection<'_> {
    fn critical_impl(&self) -> bool {
        self.critical
    }
    fn points_impl(&self) -> &[CrlDistributionPointProjection<'_>] {
        &self.points
    }
}

impl CertificateProjections<'_> {
    fn der_impl(&self) -> &[u8] {
        self.source.der()
    }
    fn subject_impl(&self) -> &EncodedDistinguishedName<'_> {
        &self.subject
    }
    fn issuer_impl(&self) -> &EncodedDistinguishedName<'_> {
        &self.issuer
    }
    fn subject_alternative_names_impl(&self) -> Option<&AlternativeNamesProjection<'_>> {
        self.san.as_ref()
    }
    fn issuer_alternative_names_impl(&self) -> Option<&AlternativeNamesProjection<'_>> {
        self.ian.as_ref()
    }
    fn authority_information_access_impl(
        &self,
    ) -> Option<&AuthorityInformationAccessProjection<'_>> {
        self.aia.as_ref()
    }
    fn crl_distribution_points_impl(&self) -> Option<&CrlDistributionPointsProjection<'_>> {
        self.crl.as_ref()
    }
}

pub(crate) fn decode_attribute(
    encoding: AttributeEncoding,
    content: &[u8],
) -> Result<DecodedNameValue<'_>, ProjectionError> {
    project_name::decode_value(&EncodedValue {
        encoding,
        der: &[],
        content,
    })
}

#[cfg(test)]
mod tests;
