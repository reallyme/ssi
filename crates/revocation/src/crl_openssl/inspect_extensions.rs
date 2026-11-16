// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 5280 Section 5.2 and 5.3 extension screening for complete CRLs.

use der::{asn1::AnyRef, Decode, Reader, SliceReader, Tag, Tagged};
use x509_parser::der_parser::oid::Oid;
use x509_parser::extensions::{ParsedExtension, X509Extension};
use x509_parser::oid_registry::{
    OID_PKIX_AUTHORITY_INFO_ACCESS, OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_CRL_NUMBER,
    OID_X509_EXT_DELTA_CRL_INDICATOR, OID_X509_EXT_FRESHEST_CRL,
    OID_X509_EXT_HOLD_INSTRUCTION_CODE, OID_X509_EXT_INVALIDITY_DATE, OID_X509_EXT_ISSUER,
    OID_X509_EXT_ISSUER_ALT_NAME, OID_X509_EXT_ISSUER_DISTRIBUTION_POINT, OID_X509_EXT_REASON_CODE,
};

use super::inspect_scope::{context, inspect_scope, invalid};
use super::{CrlError, CrlIssuingDistributionPoint, CrlVerificationProfile};

/// Maximum number of CRL-level extensions accepted.
pub const MAX_CRL_EXTENSIONS: usize = 32;
/// Maximum number of extensions accepted on one revoked-certificate entry.
pub const MAX_CRL_ENTRY_EXTENSIONS: usize = 16;

const MAX_CRL_NUMBER_BYTES: usize = 20;

#[derive(Default)]
pub(super) struct ExtensionFacts<'a> {
    pub(super) scope: Option<CrlIssuingDistributionPoint>,
    pub(super) number: Option<&'a [u8]>,
    pub(super) authority_key_identifier: Option<&'a [u8]>,
}

pub(super) fn inspect_crl_extensions<'a>(
    extensions: &[X509Extension<'a>],
    profile: CrlVerificationProfile,
) -> Result<ExtensionFacts<'a>, CrlError> {
    if extensions.len() > MAX_CRL_EXTENSIONS {
        return Err(CrlError::TooLarge);
    }
    reject_duplicates(extensions)?;
    let strict_mdl = profile == CrlVerificationProfile::IsoMdl;
    let mut facts = ExtensionFacts::default();
    for extension in extensions {
        let oid = &extension.oid;
        if *oid == OID_X509_EXT_DELTA_CRL_INDICATOR {
            return Err(CrlError::UnsupportedScope);
        }
        if *oid == OID_X509_EXT_ISSUER_DISTRIBUTION_POINT {
            facts.scope = Some(inspect_scope(extension.value, extension.critical, profile)?);
            continue;
        }
        if *oid == OID_X509_EXT_CRL_NUMBER || *oid == OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER {
            if strict_mdl && extension.critical {
                return Err(CrlError::UnsupportedScope);
            }
            if *oid == OID_X509_EXT_CRL_NUMBER {
                let value = AnyRef::from_der(extension.value).map_err(invalid)?;
                if value.tag() != Tag::Integer {
                    return Err(CrlError::InvalidCrl);
                }
                facts.number = Some(unsigned_integer(value.value(), MAX_CRL_NUMBER_BYTES)?);
            } else {
                facts.authority_key_identifier = inspect_aki(extension)?;
            }
            continue;
        }
        if strict_mdl {
            return Err(CrlError::UnsupportedScope);
        }
        let understood = *oid == OID_X509_EXT_ISSUER_ALT_NAME
            || *oid == OID_PKIX_AUTHORITY_INFO_ACCESS
            || *oid == OID_X509_EXT_FRESHEST_CRL;
        if extension.critical && !understood {
            return Err(CrlError::UnsupportedCriticalExtension);
        }
    }
    if (strict_mdl && facts.number.is_none())
        || ((strict_mdl || facts.scope.is_some()) && facts.authority_key_identifier.is_none())
    {
        return Err(CrlError::UnsupportedScope);
    }
    Ok(facts)
}

pub(super) fn inspect_aki<'a>(extension: &X509Extension<'a>) -> Result<Option<&'a [u8]>, CrlError> {
    if !matches!(
        extension.parsed_extension(),
        ParsedExtension::AuthorityKeyIdentifier(_)
    ) {
        return Err(CrlError::InvalidCrl);
    }
    let value = AnyRef::from_der(extension.value).map_err(invalid)?;
    if value.tag() != Tag::Sequence || value.value().is_empty() {
        return Err(CrlError::InvalidCrl);
    }
    let mut fields = SliceReader::new(value.value()).map_err(invalid)?;
    let mut key_identifier = None;
    // Walk the original optional fields in DER order. This catches trailing
    // fields and duplicates that a projection may omit.
    for tag in [context(0, false), context(1, true), context(2, false)] {
        if fields.is_finished() || Tag::peek(&fields).map_err(invalid)? != tag {
            continue;
        }
        let value: AnyRef<'_> = fields.decode().map_err(invalid)?;
        if value.value().is_empty() {
            return Err(CrlError::InvalidCrl);
        }
        if tag == context(0, false) {
            key_identifier = Some(value.value());
        }
    }
    fields.finish().map_err(invalid)?;
    Ok(key_identifier)
}

pub(super) fn unsigned_integer(value: &[u8], maximum: usize) -> Result<&[u8], CrlError> {
    let (&first, rest) = value.split_first().ok_or(CrlError::InvalidCrl)?;
    if first & 0x80 != 0 {
        return Err(CrlError::InvalidCrl);
    }
    let magnitude = if first == 0 && !rest.is_empty() {
        if rest.first().is_some_and(|byte| byte & 0x80 == 0) {
            return Err(CrlError::InvalidCrl);
        }
        rest
    } else {
        value
    };
    if magnitude.len() > maximum {
        return Err(CrlError::InvalidCrl);
    }
    Ok(magnitude)
}

/// Screen extensions on one revoked-certificate entry.
///
/// The certificate issuer entry extension (Section 5.3.3) only appears in
/// indirect CRLs and changes which issuer later entries belong to, so it is
/// rejected. Unrecognized critical entry extensions are rejected.
pub(super) fn inspect_entry_extensions(extensions: &[X509Extension<'_>]) -> Result<(), CrlError> {
    if extensions.len() > MAX_CRL_ENTRY_EXTENSIONS {
        return Err(CrlError::TooLarge);
    }
    reject_duplicates(extensions)?;
    for extension in extensions {
        let oid = &extension.oid;
        if *oid == OID_X509_EXT_ISSUER {
            return Err(CrlError::UnsupportedScope);
        }
        if *oid == OID_X509_EXT_REASON_CODE {
            // The reason controls the status, and the backend's projection
            // can discard trailing bytes. Validate the complete DER value.
            let reason = AnyRef::from_der(extension.value).map_err(invalid)?;
            if reason.tag() != Tag::Enumerated || !matches!(reason.value(), [0..=6] | [8..=10]) {
                return Err(CrlError::InvalidCrl);
            }
        }
        let understood = *oid == OID_X509_EXT_REASON_CODE
            || *oid == OID_X509_EXT_INVALIDITY_DATE
            || *oid == OID_X509_EXT_HOLD_INSTRUCTION_CODE;
        if extension.critical && !understood {
            return Err(CrlError::UnsupportedCriticalExtension);
        }
    }
    Ok(())
}

/// RFC 5280 Section 4.2: an extension must not appear more than once.
fn reject_duplicates(extensions: &[X509Extension<'_>]) -> Result<(), CrlError> {
    let mut seen: Vec<&Oid<'_>> = Vec::with_capacity(extensions.len());
    for extension in extensions {
        if seen.contains(&&extension.oid) {
            return Err(CrlError::InvalidCrl);
        }
        seen.push(&extension.oid);
    }
    Ok(())
}
