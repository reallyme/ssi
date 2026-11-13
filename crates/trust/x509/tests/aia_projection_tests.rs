// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

//! Public-API acceptance executed on both native and WebAssembly targets.
//!
//! The synthetic fixture extends the existing projection certificate with AIA
//! and synthetic Names. Its original signature does not authenticate this body;
//! these tests exercise parsing and ownership, never certificate authentication.

use reallyme_codec::base64::base64_to_bytes;
use reallyme_trust_x509::{
    parse_cert_der,
    projections::{
        project_certificate, DecodedNameValue, GeneralNameValue, ProjectionErrorReason,
        ProtectedNameText,
    },
};

const FIXTURE: &str = include_str!("fixtures/aia_projection.der.b64");
const OCSP: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1];
const CA_ISSUERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 2];

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn consumer_observes_every_aia_method_location_and_source_encoding() {
    let der = base64_to_bytes(FIXTURE.trim()).unwrap();
    let view = project_certificate(&der).unwrap();
    let aia = view.authority_information_access().unwrap();
    assert!(aia.critical());
    let descriptions = aia.access_descriptions();
    assert_eq!(descriptions.len(), 4);
    assert_eq!(descriptions[0].access_method().content(), OCSP);
    assert_eq!(descriptions[1].access_method().der(), [6, 3, 0x2a, 3, 4]);
    assert_eq!(descriptions[2].access_method().content(), CA_ISSUERS);
    assert_eq!(descriptions[3].access_method().content(), OCSP);
    assert!(
        matches!(descriptions[0].access_location().value(), GeneralNameValue::UniformResourceIdentifier(uri) if uri.as_str() == "https://OCSP.example.test/%41")
    );
    assert!(
        matches!(descriptions[2].access_location().value(), GeneralNameValue::Rfc822Name(email) if email.as_str() == "Issuer@EXAMPLE.test")
    );
    assert!(
        matches!(descriptions[3].access_location().value(), GeneralNameValue::DnsName(name) if name.as_str() == "non-uri-ocsp.example.test")
    );
    let source = der.as_ptr_range();
    assert!(source.contains(&aia.encoded().content().as_ptr()));
    for description in descriptions {
        assert!(source.contains(&description.encoded().der().as_ptr()));
        assert!(source.contains(&description.access_method().content().as_ptr()));
        assert!(source.contains(&description.access_location().encoded().der().as_ptr()));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn consumer_uses_original_owner_and_protected_redacted_directory_text() {
    fn zeroizes<T: zeroize::ZeroizeOnDrop>() {}
    zeroizes::<ProtectedNameText>();
    let der = base64_to_bytes(FIXTURE.trim()).unwrap();
    let mut owner = parse_cert_der(&der).unwrap();
    assert_eq!(owner.profile.authority_information_access.len(), 1);
    owner.profile.authority_information_access.clear();
    let view = owner.projections().unwrap();
    let aia = view.authority_information_access().unwrap();
    assert_eq!(view.der().as_ptr(), owner.der.as_ptr());
    assert_eq!(aia.access_descriptions().len(), 4);
    let location = aia.access_descriptions()[1].access_location().value();
    if let GeneralNameValue::DirectoryName(name) = location {
        let attribute = &name.rdns()[0].attributes()[0];
        assert_eq!(attribute.value().encoding().tag_number, 30);
        assert!(matches!(attribute.decoded(), DecodedNameValue::Unicode(_)));
        assert_eq!(attribute.decoded().text(), Some("PII"));
    } else {
        assert!(matches!(location, GeneralNameValue::DirectoryName(_)));
    }
    let diagnostic = format!("{aia:?}");
    assert!(!diagnostic.contains("example.test"));
    assert!(!diagnostic.contains("EXAMPLE.test"));
    assert!(!diagnostic.contains("PII"));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn consumer_rejects_malformed_ia5_and_trailing_certificate_bytes() {
    let mut der = base64_to_bytes(FIXTURE.trim()).unwrap();
    let marker = b"https://OCSP.example.test/%41";
    let offset = der
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap();
    der[offset] = 0xff;
    assert_eq!(
        project_certificate(&der).unwrap_err().reason,
        ProjectionErrorReason::InvalidStringEncoding
    );
    let mut der = base64_to_bytes(FIXTURE.trim()).unwrap();
    der.push(0);
    assert_eq!(
        project_certificate(&der).unwrap_err().reason,
        ProjectionErrorReason::InvalidDer
    );
}
