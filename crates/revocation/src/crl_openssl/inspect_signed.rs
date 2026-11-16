// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier},
    Decode, Reader, SliceReader, Tag, Tagged,
};
use x509_parser::oid_registry::{
    OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ECDSA_WITH_SHA512,
};

use super::inspect_extensions::{MAX_CRL_ENTRY_EXTENSIONS, MAX_CRL_EXTENSIONS};
use super::inspect_scope::{context, invalid};
use super::parse::MAX_CRL_REVOKED_ENTRIES;
use super::CrlError;

pub(super) fn inspect_signed(der: &[u8], strict_mdl: bool) -> Result<usize, CrlError> {
    let mut list = sequence(AnyRef::from_der(der).map_err(invalid)?)?;
    let mut tbs = sequence(list.decode().map_err(invalid)?)?;
    let outer_algorithm = list.tlv_bytes().map_err(invalid)?;
    let signature: BitStringRef<'_> = list.decode().map_err(invalid)?;
    if signature.as_bytes().is_none_or(<[u8]>::is_empty) {
        return Err(CrlError::InvalidCrl);
    }
    list.finish().map_err(invalid)?;

    let version_two = if Tag::peek(&tbs).map_err(invalid)? == Tag::Integer {
        let version: AnyRef<'_> = tbs.decode().map_err(invalid)?;
        if version.value() != [1] {
            return Err(CrlError::InvalidCrl);
        }
        true
    } else {
        false
    };
    let inner_algorithm = tbs.tlv_bytes().map_err(invalid)?;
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
    let mut fields = sequence(AnyRef::from_der(encoded).map_err(invalid)?)?;
    let oid: AnyRef<'_> = fields.decode().map_err(invalid)?;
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
    mut tbs: SliceReader<'_>,
    version_two: bool,
    strict_mdl: bool,
) -> Result<usize, CrlError> {
    let issuer: AnyRef<'_> = tbs.decode().map_err(invalid)?;
    if issuer.tag() != Tag::Sequence {
        return Err(CrlError::InvalidCrl);
    }
    if !read_time(&mut tbs)? || !read_time(&mut tbs)? {
        return Err(CrlError::InvalidTime);
    }
    let entry_count = if !tbs.is_finished() && Tag::peek(&tbs).map_err(invalid)? == Tag::Sequence {
        inspect_entries(
            sequence(tbs.decode().map_err(invalid)?)?,
            version_two,
            strict_mdl,
        )?
    } else {
        0
    };
    if !tbs.is_finished() {
        let extensions: AnyRef<'_> = tbs.decode().map_err(invalid)?;
        if !version_two || extensions.tag() != context(0, true) {
            return Err(CrlError::InvalidCrl);
        }
        let extensions = AnyRef::from_der(extensions.value()).map_err(invalid)?;
        inspect_extension_wrappers(sequence(extensions)?, MAX_CRL_EXTENSIONS)?;
    }
    tbs.finish().map_err(invalid)?;
    Ok(entry_count)
}

fn inspect_entries(
    mut entries: SliceReader<'_>,
    version_two: bool,
    strict_mdl: bool,
) -> Result<usize, CrlError> {
    let mut count = 0_usize;
    while !entries.is_finished() {
        count = count.checked_add(1).ok_or(CrlError::TooLarge)?;
        if count > MAX_CRL_REVOKED_ENTRIES {
            return Err(CrlError::TooLarge);
        }
        let mut entry = sequence(entries.decode().map_err(invalid)?)?;
        let serial: AnyRef<'_> = entry.decode().map_err(invalid)?;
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
            inspect_extension_wrappers(
                sequence(entry.decode().map_err(invalid)?)?,
                MAX_CRL_ENTRY_EXTENSIONS,
            )?;
        }
        entry.finish().map_err(invalid)?;
    }
    Ok(count)
}

fn inspect_extension_wrappers(
    mut extensions: SliceReader<'_>,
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
        let mut fields = sequence(extensions.decode().map_err(invalid)?)?;
        let _: ObjectIdentifier = fields.decode().map_err(invalid)?;
        if Tag::peek(&fields).map_err(invalid)? == Tag::Boolean {
            // DER omits the DEFAULT FALSE. The typed decoder also rejects
            // noncanonical encodings of TRUE.
            let critical: bool = fields.decode().map_err(invalid)?;
            if !critical {
                return Err(CrlError::InvalidCrl);
            }
        }
        let value: AnyRef<'_> = fields.decode().map_err(invalid)?;
        if value.tag() != Tag::OctetString {
            return Err(CrlError::InvalidCrl);
        }
        fields.finish().map_err(invalid)?;
    }
    Ok(())
}

fn read_time(reader: &mut SliceReader<'_>) -> Result<bool, CrlError> {
    if reader.is_finished() {
        return Ok(false);
    }
    let value: AnyRef<'_> = reader.decode().map_err(invalid)?;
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

fn sequence(value: AnyRef<'_>) -> Result<SliceReader<'_>, CrlError> {
    if value.tag() != Tag::Sequence {
        return Err(CrlError::InvalidCrl);
    }
    SliceReader::new(value.value()).map_err(invalid)
}
