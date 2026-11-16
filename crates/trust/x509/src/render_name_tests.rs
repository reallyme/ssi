// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use asn1_rs::FromDer;
use x509_parser::x509::X509Name;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut output = vec![tag, u8::try_from(content.len()).unwrap()];
    output.extend_from_slice(content);
    output
}

fn attribute(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
    let mut content = tlv(6, oid);
    content.extend(tlv(tag, value));
    tlv(0x30, &content)
}

#[test]
fn display_matches_legacy_names_without_attribute_copies() {
    for (tag, content) in [
        (0x0c, "Alice Å".as_bytes()),
        (0x13, b"US".as_slice()),
        (0x1e, b"\0A\0l\0i\0c\0e".as_slice()),
        (0x04, b"\0\xff\x80".as_slice()),
        (0x0c, b"\xff".as_slice()),
        (0x1e, b"\xd8\x00".as_slice()),
    ] {
        for oid in [b"\x55\x04\x03".as_slice(), b"\x2a\x03\x04".as_slice()] {
            let first = attribute(oid, tag, content);
            let mut multiple = first.clone();
            multiple.extend(attribute(b"\x55\x04\x06", 0x13, b"US"));
            let mut rdns = tlv(0x31, &multiple);
            rdns.extend(tlv(0x31, &first));
            for der in [tlv(0x30, &tlv(0x31, &first)), tlv(0x30, &rdns)] {
                let (remaining, name) = X509Name::from_der(&der).unwrap();
                assert!(remaining.is_empty());
                assert_eq!(super::render(&name).unwrap(), name.to_string());
            }
        }
    }
}
