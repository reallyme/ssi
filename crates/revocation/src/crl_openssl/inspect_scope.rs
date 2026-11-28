// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::read_crl_der::{CrlDerReader, CrlDerValue, Tag};

use super::{CrlError, CrlIssuingDistributionPoint, CrlVerificationProfile};

/// Maximum URI alternatives in one issuing distribution point.
pub const MAX_CRL_DISTRIBUTION_POINT_NAMES: usize = 16;
/// Maximum length of one issuing distribution point URI, in bytes.
pub const MAX_CRL_DISTRIBUTION_POINT_URI_BYTES: usize = 2048;

const MAX_IDP_DER_BYTES: usize = 16 * 1024;

pub(super) fn inspect_scope(
    encoded: &[u8],
    critical: bool,
    profile: CrlVerificationProfile,
) -> Result<CrlIssuingDistributionPoint, CrlError> {
    if !matches!(
        profile,
        CrlVerificationProfile::NamedUri | CrlVerificationProfile::NamedUriAllowNoncritical
    ) || (!critical && profile != CrlVerificationProfile::NamedUriAllowNoncritical)
    {
        return Err(CrlError::UnsupportedScope);
    }
    if encoded.len() > MAX_IDP_DER_BYTES {
        return Err(CrlError::TooLarge);
    }

    let idp = expect(CrlDerValue::from_der(encoded)?, Tag::Sequence)?;
    let mut fields = CrlDerReader::new(idp)?;
    let first: CrlDerValue<'_> = fields.read()?;
    let name_field = distribution_point(first)?;
    if !fields.is_finished() {
        let extra: CrlDerValue<'_> = fields.read()?;
        // Only the name is supported. Presence of any reason or class flag
        // would require coverage rules beyond URI matching.
        return Err(forbidden_field(extra.tag()));
    }

    let name = CrlDerValue::from_der(name_field)?;
    let names = match name.tag() {
        tag if tag == context(0, true) => name.value(),
        tag if tag == context(1, true) => return Err(CrlError::UnsupportedScope),
        _ => return Err(CrlError::InvalidCrl),
    };
    let mut names = CrlDerReader::new(names)?;
    let mut scope = CrlIssuingDistributionPoint::default().with_critical(critical);
    while !names.is_finished() {
        if scope.uri.len() >= MAX_CRL_DISTRIBUTION_POINT_NAMES {
            return Err(CrlError::TooLarge);
        }
        let name: CrlDerValue<'_> = names.read()?;
        if name.tag() != context(6, false) {
            return Err(CrlError::UnsupportedScope);
        }
        let uri = name.value();
        if uri.len() > MAX_CRL_DISTRIBUTION_POINT_URI_BYTES {
            return Err(CrlError::TooLarge);
        }
        // Parse for RFC URI syntax only. Equality later compares the received
        // IA5 text directly, including case and percent-escape spelling.
        let uri = core::str::from_utf8(uri).map_err(|_| CrlError::InvalidCrl)?;
        reallyme_trust_x509::validate_general_name_uri(uri).map_err(|_| CrlError::InvalidCrl)?;
        scope.uri.push(uri.to_owned().into());
    }
    if scope.uri.is_empty() {
        return Err(CrlError::InvalidCrl);
    }
    Ok(scope)
}

fn distribution_point(value: CrlDerValue<'_>) -> Result<&[u8], CrlError> {
    if value.tag() == context(0, true) {
        Ok(value.value())
    } else {
        Err(forbidden_field(value.tag()))
    }
}

fn forbidden_field(tag: Tag) -> CrlError {
    if matches!(
        tag,
        Tag::ContextSpecific {
            constructed: false,
            number: 1..=5,
        }
    ) {
        CrlError::UnsupportedScope
    } else {
        CrlError::InvalidCrl
    }
}

fn expect(value: CrlDerValue<'_>, tag: Tag) -> Result<&[u8], CrlError> {
    if value.tag() != tag {
        return Err(CrlError::InvalidCrl);
    }
    Ok(value.value())
}

pub(super) const fn context(number: u8, constructed: bool) -> Tag {
    Tag::ContextSpecific {
        number,
        constructed,
    }
}
