// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::build_signature_structure;
#[test]
fn shared_structure_preserves_protected_and_payload_bytes() -> Result<(), crate::RegistrationError>
{
    let encoded = build_signature_structure(&[0xa0], b"payload")?;
    assert_eq!(
        encoded.as_slice(),
        b"\x84\x6aSignature1\x41\xa0\x40\x47payload"
    );
    Ok(())
}
#[test]
fn shared_structure_supports_registration_payloads_above_one_mib(
) -> Result<(), crate::RegistrationError> {
    let payload = zeroize::Zeroizing::new(vec![0x42; 1_200_000]);
    let encoded = build_signature_structure(&[0xa0], &payload)?;
    assert!(encoded.ends_with(payload.as_slice()));
    assert!(encoded.len() <= super::super::super::MAX_REPRESENTATION_BYTES);
    Ok(())
}
