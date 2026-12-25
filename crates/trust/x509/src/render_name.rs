// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve the legacy display spelling without allocating attribute copies.
//! Identity and chaining continue to use the original DER Name, never this text.

use crate::X509Error;
use asn1_rs::Tag;
use core::fmt::{self, Write};
use x509_parser::{
    objects::{oid2abbrev, oid_registry},
    x509::X509Name,
};
use zeroize::Zeroizing;

struct Length(usize);
impl Write for Length {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 = self.0.checked_add(text.len()).ok_or(fmt::Error)?;
        Ok(())
    }
}

pub(super) fn render(name: &X509Name<'_>) -> Result<String, X509Error> {
    let mut length = Length(0);
    if display(name, &mut length).is_err() {
        // The original X509Name Display also substituted this fixed spelling
        // when an attribute could not be rendered as its declared string type.
        return Ok("<X509Error: Invalid X.509 name>".to_owned());
    }
    let mut output = Zeroizing::new(String::new());
    output
        .try_reserve_exact(length.0)
        .map_err(|_| X509Error::ParseError)?;
    display(name, &mut *output).map_err(|_| X509Error::ParseError)?;
    Ok(core::mem::take(&mut *output))
}

fn display(name: &X509Name<'_>, output: &mut impl Write) -> fmt::Result {
    for (rdn_index, rdn) in name.iter_rdn().enumerate() {
        if rdn_index != 0 {
            output.write_str(", ")?;
        }
        for (attribute_index, attribute) in rdn.iter().enumerate() {
            if attribute_index != 0 {
                output.write_str(" + ")?;
            }
            match oid2abbrev(attribute.attr_type(), oid_registry()) {
                Ok(label) => output.write_str(label)?,
                Err(_) => write!(output, "{:?}", attribute.attr_type())?,
            }
            output.write_char('=')?;
            let value = attribute.attr_value();
            match value.tag() {
                Tag::NumericString
                | Tag::VisibleString
                | Tag::PrintableString
                | Tag::GeneralString
                | Tag::ObjectDescriptor
                | Tag::GraphicString
                | Tag::T61String
                | Tag::VideotexString
                | Tag::Utf8String
                | Tag::Ia5String => {
                    output.write_str(core::str::from_utf8(value.data).map_err(|_| fmt::Error)?)?;
                }
                Tag::BmpString => {
                    if !value.data.len().is_multiple_of(2) {
                        return Err(fmt::Error);
                    }
                    let mut units = Zeroizing::new(Vec::new());
                    units
                        .try_reserve_exact(value.data.len() / 2)
                        .map_err(|_| fmt::Error)?;
                    for pair in value.data.as_chunks::<2>().0 {
                        units.push(u16::from_be_bytes(*pair));
                    }
                    for character in char::decode_utf16(units.iter().copied()) {
                        let character = character.map_err(|_| fmt::Error)?;
                        let mut bytes = Zeroizing::new([0_u8; 4]);
                        output.write_str(character.encode_utf8(&mut *bytes))?;
                    }
                }
                _ => {
                    for byte in value.as_bytes() {
                        write!(output, "{byte:02X}")?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "render_name_tests.rs"]
mod tests;
