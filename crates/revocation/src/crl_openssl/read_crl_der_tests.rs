// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{CrlDerReader, CrlDerValue, CrlError, Tag};

#[test]
fn shared_der_rejects_noncanonical_headers_and_primitive_contents() {
    let cases: &[&[u8]] = &[
        &[],
        &[0x02],
        &[0x02, 0x81, 1, 0],
        &[0x30, 0x80, 0, 0],
        &[0x02, 2, 0, 1],
        &[0x01, 1, 1],
        &[0x03, 2, 1, 1],
        &[0x06, 1, 0x80],
        &[0x02, 1, 0, 0],
    ];
    for encoded in cases {
        assert!(matches!(
            CrlDerValue::from_der(encoded),
            Err(CrlError::InvalidCrl)
        ));
    }
}

#[test]
fn schema_reader_requires_consumption_without_copying_received_values() -> Result<(), CrlError> {
    let encoded = [0x02, 1, 1, 0x01, 1, 0xff];
    let mut reader = CrlDerReader::new(&encoded)?;
    assert!(reader.peek()? == Tag::Integer);
    let value = reader.read()?;
    assert_eq!(value.value(), &[1]);
    assert_eq!(value.encoded().as_ptr(), encoded.as_ptr());
    assert!(matches!(reader.finish(), Err(CrlError::InvalidCrl)));
    Ok(())
}
