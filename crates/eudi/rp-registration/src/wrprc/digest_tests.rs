// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parse_registration_certificate;
use crate::{ArtifactDigest, RegistrationCertificateBinding, RegistrationError};

#[test]
fn wrprc_semantic_digest_preserves_the_legacy_preimage() -> Result<(), RegistrationError> {
    let parsed = parse_registration_certificate(include_bytes!(
        "../../tests/vectors/valid-wrprc-payload.json"
    ))?;
    assert_eq!(
        parsed.semantic_content_digest.as_bytes(),
        &[
            0x8d, 0xe2, 0x0e, 0xb3, 0xfc, 0xea, 0xe1, 0x85, 0x74, 0x92, 0xa1, 0x76, 0xed, 0x5a,
            0xee, 0xfd, 0x87, 0xc6, 0x1c, 0xd4, 0x1c, 0x74, 0x4a, 0x8d, 0xb7, 0xcf, 0x42, 0xde,
            0x99, 0x2f, 0xc8, 0xfd,
        ]
    );
    Ok(())
}

#[test]
fn wrprc_binding_digest_preserves_nulls_and_digest_octets() -> Result<(), RegistrationError> {
    let binding = RegistrationCertificateBinding::try_new(
        "rp",
        "service",
        "purpose",
        None,
        ArtifactDigest::from_bytes([0; 32]),
        ArtifactDigest::from_bytes([255; 32]),
    )?;
    assert_eq!(
        binding.digest()?.as_bytes(),
        &[
            0xf0, 0x8d, 0x69, 0xd8, 0x1a, 0x85, 0xd7, 0x90, 0x68, 0x1b, 0xce, 0xe0, 0xbc, 0x64,
            0x53, 0x6e, 0x34, 0xf1, 0x53, 0x58, 0xe0, 0x2d, 0xda, 0xc9, 0x91, 0x89, 0x0c, 0xf0,
            0xc6, 0x56, 0xd5, 0x86,
        ]
    );
    Ok(())
}
