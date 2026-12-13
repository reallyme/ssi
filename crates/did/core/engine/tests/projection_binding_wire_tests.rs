// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility for the historical DID projection hash.

use reallyme_did_core::{
    projection_binding::{projection_binding_hash, ProjectionBinding},
    DidCoreError,
};
use reallyme_did_types::{DNSBinding, DomainVerification, WellKnownBinding};

#[test]
fn projection_binding_retains_legacy_hash() -> Result<(), DidCoreError> {
    let domains = [
        DomainVerification {
            verification_type: "DomainVerification".to_owned(),
            method: "dns".to_owned(),
            domain: "rp.example".to_owned(),
            dns: Some(DNSBinding {
                record_name: "_did.rp.example".to_owned(),
                txt_value: "did:me:fixture".to_owned(),
            }),
            wellknown: None,
        },
        DomainVerification {
            verification_type: "DomainVerification".to_owned(),
            method: "wellknown".to_owned(),
            domain: "example.org".to_owned(),
            dns: None,
            wellknown: Some(WellKnownBinding {
                uri: "https://example.org/.well-known/did.json".to_owned(),
                content: "did:me:other".to_owned(),
            }),
        },
    ];

    let digest = projection_binding_hash(&ProjectionBinding {
        context: &["https://www.w3.org/ns/did/v1".to_owned()],
        also_known_as: &["did:web:rp.example".to_owned()],
        key_history: &[],
        domain_verification: &domains,
        hardware_bound: Some(false),
        biometric_protected: None,
        user_verification_method: None,
        device_model: Some("Model A"),
        eudi_level_of_assurance: None,
        eudi_schema_version: Some("1.0"),
    })?;
    assert_eq!(
        digest,
        [
            0xc4, 0xe5, 0xf1, 0xc2, 0xdc, 0x88, 0xb9, 0xfe, 0xf4, 0x00, 0xb0, 0xcb, 0x23, 0x4b,
            0x42, 0x85, 0x5e, 0x60, 0xa2, 0xc6, 0xe1, 0x8a, 0xf9, 0x31, 0x9a, 0x3e, 0x65, 0xf0,
            0x4c, 0x70, 0x79, 0xb9,
        ]
    );
    Ok(())
}
