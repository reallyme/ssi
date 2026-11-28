// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::read_crl_der::{CrlDerReader, CrlDerValue, Tag};
use x509_parser::oid_registry::{
    OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ECDSA_WITH_SHA512,
};

use super::inspect_extensions::{MAX_CRL_ENTRY_EXTENSIONS, MAX_CRL_EXTENSIONS};
use super::inspect_scope::context;
use super::parse::MAX_CRL_REVOKED_ENTRIES;
use super::CrlError;

pub(super) fn inspect_signed(der: &[u8], strict_mdl: bool) -> Result<usize, CrlError> {
    let mut list = sequence(CrlDerValue::from_der(der)?)?;
    let mut tbs = sequence(list.read()?)?;
    let outer_algorithm = list.read_encoded()?;
    let signature = list.read()?;
    if signature.tag() != Tag::BitString
        || signature.value().first() != Some(&0)
        || signature.value().len() <= 1
    {
        return Err(CrlError::InvalidCrl);
    }
    list.finish()?;

    let version_two = if tbs.peek()? == Tag::Integer {
        let version: CrlDerValue<'_> = tbs.read()?;
        if version.value() != [1] {
            return Err(CrlError::InvalidCrl);
        }
        true
    } else {
        false
    };
    let inner_algorithm = tbs.read_encoded()?;
    if inner_algorithm != outer_algorithm {
        return Err(CrlError::Unsupported);
    }
    if strict_mdl {
        if !version_two {
            return Err(CrlError::Unsupported);
        }
        require_ecdsa(outer_algorithm)?;
    }
    inspect_tbs(tbs, version_two, strict_mdl)
}

fn require_ecdsa(encoded: &[u8]) -> Result<(), CrlError> {
    let mut fields = sequence(CrlDerValue::from_der(encoded)?)?;
    let oid: CrlDerValue<'_> = fields.read()?;
    if oid.tag() != Tag::ObjectIdentifier
        || !fields.is_finished()
        || ![
            OID_SIG_ECDSA_WITH_SHA256,
            OID_SIG_ECDSA_WITH_SHA384,
            OID_SIG_ECDSA_WITH_SHA512,
        ]
        .iter()
        .any(|algorithm| algorithm.as_bytes() == oid.value())
    {
        return Err(CrlError::Unsupported);
    }
    Ok(())
}

fn inspect_tbs(
    mut tbs: CrlDerReader<'_>,
    version_two: bool,
    strict_mdl: bool,
) -> Result<usize, CrlError> {
    let issuer: CrlDerValue<'_> = tbs.read()?;
    if issuer.tag() != Tag::Sequence {
        return Err(CrlError::InvalidCrl);
    }
    if !read_time(&mut tbs)? || !read_time(&mut tbs)? {
        return Err(CrlError::InvalidTime);
    }
    let entry_count = if !tbs.is_finished() && tbs.peek()? == Tag::Sequence {
        inspect_entries(sequence(tbs.read()?)?, version_two, strict_mdl)?
    } else {
        0
    };
    if !tbs.is_finished() {
        let extensions: CrlDerValue<'_> = tbs.read()?;
        if !version_two || extensions.tag() != context(0, true) {
            return Err(CrlError::InvalidCrl);
        }
        let extensions = CrlDerValue::from_der(extensions.value())?;
        inspect_extension_wrappers(sequence(extensions)?, MAX_CRL_EXTENSIONS)?;
    }
    tbs.finish()?;
    Ok(entry_count)
}

fn inspect_entries(
    mut entries: CrlDerReader<'_>,
    version_two: bool,
    strict_mdl: bool,
) -> Result<usize, CrlError> {
    let mut count = 0_usize;
    while !entries.is_finished() {
        count = count.checked_add(1).ok_or(CrlError::TooLarge)?;
        if count > MAX_CRL_REVOKED_ENTRIES {
            return Err(CrlError::TooLarge);
        }
        let mut entry = sequence(entries.read()?)?;
        let serial: CrlDerValue<'_> = entry.read()?;
        if serial.tag() != Tag::Integer || !read_time(&mut entry)? {
            return Err(CrlError::InvalidCrl);
        }
        if !entry.is_finished() {
            // Strict mDL requires this field to be absent, including an
            // encoded empty sequence that other parsers project as no extensions.
            if strict_mdl {
                return Err(CrlError::UnsupportedScope);
            }
            if !version_two {
                return Err(CrlError::InvalidCrl);
            }
            inspect_extension_wrappers(sequence(entry.read()?)?, MAX_CRL_ENTRY_EXTENSIONS)?;
        }
        entry.finish()?;
    }
    Ok(count)
}

fn inspect_extension_wrappers(
    mut extensions: CrlDerReader<'_>,
    limit: usize,
) -> Result<(), CrlError> {
    if extensions.is_finished() {
        return Err(CrlError::InvalidCrl);
    }
    let mut count = 0_usize;
    while !extensions.is_finished() {
        count = count.checked_add(1).ok_or(CrlError::TooLarge)?;
        if count > limit {
            return Err(CrlError::TooLarge);
        }
        let mut fields = sequence(extensions.read()?)?;
        if fields.read()?.tag() != Tag::ObjectIdentifier {
            return Err(CrlError::InvalidCrl);
        }
        if fields.peek()? == Tag::Boolean {
            // DER omits the DEFAULT FALSE. The typed decoder also rejects
            // noncanonical encodings of TRUE.
            let critical = fields.read()?.value() == [0xff];
            if !critical {
                return Err(CrlError::InvalidCrl);
            }
        }
        let value: CrlDerValue<'_> = fields.read()?;
        if value.tag() != Tag::OctetString {
            return Err(CrlError::InvalidCrl);
        }
        fields.finish()?;
    }
    Ok(())
}

fn read_time(reader: &mut CrlDerReader<'_>) -> Result<bool, CrlError> {
    if reader.is_finished() {
        return Ok(false);
    }
    let value: CrlDerValue<'_> = reader.read()?;
    // RFC 5280 requires seconds and UTC for both Time encodings.
    // The calendar values are validated by the CRL parser.
    let digit_count = match value.tag() {
        Tag::UtcTime => 12,
        Tag::GeneralizedTime => 14,
        _ => return Ok(false),
    };
    Ok(value
        .value()
        .strip_suffix(b"Z")
        .is_some_and(|digits| digits.len() == digit_count && digits.iter().all(u8::is_ascii_digit)))
}

fn sequence(value: CrlDerValue<'_>) -> Result<CrlDerReader<'_>, CrlError> {
    if value.tag() != Tag::Sequence {
        return Err(CrlError::InvalidCrl);
    }
    CrlDerReader::new(value.value())
}
