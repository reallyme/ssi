// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

const MAX_FIXTURE_PROJECTION_ACCESS_DESCRIPTIONS: usize =
    MAX_PROJECTION_ACCESS_DESCRIPTIONS.checked_add(1).unwrap();
use super::{certificate, dn, error, project_certificate, tlv, with_extensions};
use crate::projections::{
    DecodedNameValue, GeneralNameValue, ProjectionErrorReason, ProtectedNameText,
    MAX_PROJECTION_ACCESS_DESCRIPTIONS, MAX_PROJECTION_DER_DEPTH, MAX_PROJECTION_GENERAL_NAMES,
};

const AIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 1];
const OCSP: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1];
const CA_ISSUERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 2];
const UNKNOWN_METHOD: &[u8] = &[0x2a, 3, 4];

fn extension(value: &[u8], critical: bool) -> Vec<u8> {
    let mut fields = tlv(6, AIA);
    if critical {
        fields.extend(tlv(1, &[0xff]));
    }
    fields.extend(tlv(4, value));
    tlv(0x30, &fields)
}
fn descriptor(method: &[u8], location: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(6, method), location.to_vec()].concat())
}
fn aia(descriptions: &[Vec<u8>], critical: bool) -> Vec<u8> {
    extension(&tlv(0x30, &descriptions.concat()), critical)
}

#[test]
fn aia_preserves_mixed_methods_locations_order_and_criticality() {
    let descriptions = vec![
        descriptor(OCSP, &tlv(0x86, b"https://OCSP.example.test/%41")),
        descriptor(CA_ISSUERS, &tlv(0x86, b"https://issuer.example.test")),
        descriptor(UNKNOWN_METHOD, &tlv(0x81, b"Contact@EXAMPLE.test")),
        descriptor(OCSP, &tlv(0x82, b"non-uri-ocsp.example.test")),
        descriptor(OCSP, &tlv(0x86, b"https://OCSP.example.test/%41")),
    ];
    for critical in [false, true] {
        let sequence = tlv(0x30, &descriptions.concat());
        let der = with_extensions(&[extension(&sequence, critical)]);
        let view = project_certificate(&der).unwrap();
        let access = view.authority_information_access().unwrap();
        assert_eq!(access.critical(), critical);
        assert_eq!(access.encoded().der(), sequence);
        assert_eq!(access.access_descriptions().len(), descriptions.len());
        for (projected, original) in access.access_descriptions().iter().zip(&descriptions) {
            assert_eq!(projected.encoded().der(), original);
            assert_eq!(projected.access_method().encoding().tag_number, 6);
        }
        let values = access.access_descriptions();
        assert_eq!(values.first().unwrap().access_method().der(), tlv(6, OCSP));
        assert!(
            matches!(values.first().unwrap().access_location().value(), GeneralNameValue::UniformResourceIdentifier(uri) if uri.as_str() == "https://OCSP.example.test/%41")
        );
        assert_eq!(values.get(1).unwrap().access_method().content(), CA_ISSUERS);
        assert_eq!(
            values.get(2).unwrap().access_method().content(),
            UNKNOWN_METHOD
        );
        assert!(
            matches!(values.get(2).unwrap().access_location().value(), GeneralNameValue::Rfc822Name(email) if email.as_str() == "Contact@EXAMPLE.test")
        );
        assert_eq!(values.get(3).unwrap().access_method().content(), OCSP);
        assert!(matches!(
            values.get(3).unwrap().access_location().value(),
            GeneralNameValue::DnsName(_)
        ));
        assert_eq!(
            values.first().unwrap().encoded().der(),
            values.get(4).unwrap().encoded().der()
        );
    }
    let der = with_extensions(&[]);
    assert!(project_certificate(&der)
        .unwrap()
        .authority_information_access()
        .is_none());
}

#[test]
fn aia_retains_all_general_name_choices_including_unsupported_forms() {
    let locations = vec![
        tlv(
            0xa0,
            &[
                tlv(6, UNKNOWN_METHOD),
                tlv(0xa0, &tlv(12, b"other-private")),
            ]
            .concat(),
        ),
        tlv(0x81, b"private@example.test"),
        tlv(0x82, b"private.example.test"),
        tlv(0xa3, &tlv(0x30, &[])),
        tlv(0xa4, &dn(30, &[0, b'P', 0, b'I', 0, b'I'])),
        tlv(0xa5, &tlv(0xa1, &tlv(12, b"edi-private"))),
        tlv(0x86, b"https://private.example.test"),
        tlv(0x87, &[192, 0, 2, 1]),
        tlv(0x88, UNKNOWN_METHOD),
    ];
    let descriptions: Vec<_> = locations
        .iter()
        .map(|location| descriptor(UNKNOWN_METHOD, location))
        .collect();
    let der = with_extensions(&[aia(&descriptions, false)]);
    let view = project_certificate(&der).unwrap();
    let access = view.authority_information_access().unwrap();
    for (description, location) in access.access_descriptions().iter().zip(&locations) {
        assert_eq!(description.access_location().encoded().der(), location);
        assert_eq!(description.access_method().content(), UNKNOWN_METHOD);
    }
    let descriptions = access.access_descriptions();
    assert!(matches!(
        descriptions.first().unwrap().access_location().value(),
        GeneralNameValue::OtherName { .. }
    ));
    assert!(matches!(
        descriptions.get(1).unwrap().access_location().value(),
        GeneralNameValue::Rfc822Name(_)
    ));
    assert!(matches!(
        descriptions.get(2).unwrap().access_location().value(),
        GeneralNameValue::DnsName(_)
    ));
    assert!(matches!(
        descriptions.get(3).unwrap().access_location().value(),
        GeneralNameValue::UnsupportedX400Address
    ));
    assert!(matches!(
        descriptions.get(4).unwrap().access_location().value(),
        GeneralNameValue::DirectoryName(_)
    ));
    assert!(matches!(
        descriptions.get(5).unwrap().access_location().value(),
        GeneralNameValue::UnsupportedEdiPartyName
    ));
    assert!(matches!(
        descriptions.get(6).unwrap().access_location().value(),
        GeneralNameValue::UniformResourceIdentifier(_)
    ));
    assert!(matches!(
        descriptions.get(7).unwrap().access_location().value(),
        GeneralNameValue::IpAddress(_)
    ));
    assert!(matches!(
        descriptions.get(8).unwrap().access_location().value(),
        GeneralNameValue::RegisteredId(_)
    ));
    assert!(!format!("{view:?}").contains("private"));
    assert!(!format!("{access:?}").contains("PII"));
}

#[test]
fn aia_rejects_malformed_descriptors_oid_encodings_and_locations() {
    let uri = tlv(0x86, b"https://ocsp.example.test");
    let oid = tlv(6, OCSP);
    let malformed = vec![
        tlv(0x31, &[oid.clone(), uri.clone()].concat()),
        tlv(0x30, &[]),
        tlv(0x30, &oid),
        tlv(0x30, &uri),
        tlv(0x30, &[oid.clone(), uri.clone(), uri.clone()].concat()),
        tlv(0x30, &[tlv(0x86, OCSP), uri.clone()].concat()),
        tlv(0x30, &[tlv(6, &[]), uri.clone()].concat()),
        tlv(0x30, &[tlv(6, &[0x80, 0x2b]), uri.clone()].concat()),
        tlv(0x30, &[tlv(6, &[0x2b, 0x80]), uri.clone()].concat()),
        descriptor(OCSP, &tlv(0x89, b"unknown-choice")),
        descriptor(OCSP, &tlv(0xa6, &uri)),
    ];
    for encoded in malformed {
        for critical in [false, true] {
            error(
                &with_extensions(&[extension(&tlv(0x30, &encoded), critical)]),
                ProjectionErrorReason::InvalidDer,
            );
        }
    }
    for payload in [
        vec![0x30, 0x80, 0, 0],
        tlv(0x30, &[]),
        tlv(0x31, &descriptor(OCSP, &uri)),
        [tlv(0x30, &descriptor(OCSP, &uri)), tlv(5, &[])].concat(),
    ] {
        error(
            &with_extensions(&[extension(&payload, false)]),
            ProjectionErrorReason::InvalidDer,
        );
    }
    let valid = tlv(0x30, &descriptor(OCSP, &uri));
    for length in 0..valid.len() {
        error(
            &with_extensions(&[extension(valid.get(..length).unwrap(), false)]),
            ProjectionErrorReason::InvalidDer,
        );
    }
    for location in [
        tlv(0x86, &[0xff]),
        tlv(0x81, "é".as_bytes()),
        tlv(0xa4, &dn(19, b"not@printable")),
    ] {
        error(
            &with_extensions(&[aia(&[descriptor(OCSP, &location)], false)]),
            ProjectionErrorReason::InvalidStringEncoding,
        );
    }
}

#[test]
fn aia_rejects_duplicate_extensions_but_keeps_duplicate_descriptors() {
    let description = descriptor(OCSP, &tlv(0x86, b"https://ocsp.example.test"));
    let extension = aia(&[description.clone(), description], false);
    let der = with_extensions(std::slice::from_ref(&extension));
    assert_eq!(
        project_certificate(&der)
            .unwrap()
            .authority_information_access()
            .unwrap()
            .access_descriptions()
            .len(),
        2
    );
    error(
        &with_extensions(&[extension.clone(), extension]),
        ProjectionErrorReason::DuplicateExtension,
    );
}

#[test]
fn aia_enforces_descriptor_and_shared_name_attribute_and_der_budgets() {
    let description = descriptor(OCSP, &tlv(0x86, b"https://ocsp.example.test"));
    let maximum = aia(
        &vec![description.clone(); MAX_PROJECTION_ACCESS_DESCRIPTIONS],
        false,
    );
    assert!(project_certificate(&with_extensions(std::slice::from_ref(&maximum))).is_ok());
    error(
        &with_extensions(&[aia(
            &vec![description; MAX_FIXTURE_PROJECTION_ACCESS_DESCRIPTIONS],
            false,
        )]),
        ProjectionErrorReason::TooManyAccessDescriptions,
    );
    let remaining = MAX_PROJECTION_GENERAL_NAMES - MAX_PROJECTION_ACCESS_DESCRIPTIONS;
    let san = super::extension(
        17,
        false,
        &tlv(
            0x30,
            &std::iter::repeat_n(tlv(0x82, b"example.test"), remaining)
                .flatten()
                .collect::<Vec<_>>(),
        ),
    );
    assert!(project_certificate(&with_extensions(&[maximum.clone(), san.clone()])).is_ok());
    let ian = super::extension(18, false, &tlv(0x30, &tlv(0x81, b"contact@example.test")));
    for extensions in [
        vec![maximum.clone(), san.clone(), ian.clone()],
        vec![ian, san, maximum],
    ] {
        error(
            &with_extensions(&extensions),
            ProjectionErrorReason::TooManyGeneralNames,
        );
    }
    let directory = tlv(
        0xa4,
        &tlv(
            0x30,
            &[super::rdn(&[tlv(12, b"A")]), super::rdn(&[tlv(12, b"B")])].concat(),
        ),
    );
    let directory_description = descriptor(UNKNOWN_METHOD, &directory);
    assert!(project_certificate(&with_extensions(&[aia(
        &vec![directory_description.clone(); 63],
        false
    )]))
    .is_ok());
    error(
        &with_extensions(&[aia(&vec![directory_description; 64], false)]),
        ProjectionErrorReason::TooManyNameAttributes,
    );
    let mut nested = tlv(5, &[]);
    for _ in 0..MAX_PROJECTION_DER_DEPTH {
        nested = tlv(0xa0, &nested);
    }
    let location = tlv(0xa0, &[tlv(6, UNKNOWN_METHOD), tlv(0xa0, &nested)].concat());
    error(
        &with_extensions(&[aia(&[descriptor(UNKNOWN_METHOD, &location)], false)]),
        ProjectionErrorReason::DerComplexityLimit,
    );
}

#[test]
fn aia_borrows_original_der_and_preserves_protected_redacted_unicode() {
    fn zeroizes<T: zeroize::ZeroizeOnDrop>() {}
    zeroizes::<ProtectedNameText>();
    let directory = tlv(0xa4, &dn(30, &[0, b'P', 0, b'I', 0, b'I']));
    let descriptions = vec![
        descriptor(OCSP, &tlv(0x86, b"https://private.example.test")),
        descriptor(UNKNOWN_METHOD, &directory),
    ];
    let der = certificate(
        &dn(12, b"subject"),
        &dn(12, b"issuer"),
        &[aia(&descriptions, false)],
    );
    let mut owner = crate::parse_cert_der(&der).unwrap();
    assert_eq!(owner.profile.authority_information_access.len(), 1);
    owner.profile.authority_information_access.clear();
    let view = owner.projections().unwrap();
    let access = view.authority_information_access().unwrap();
    let range = owner.der.as_ptr_range();
    assert!(range.contains(&access.encoded().der().as_ptr()));
    for description in access.access_descriptions() {
        assert!(range.contains(&description.encoded().der().as_ptr()));
        assert!(range.contains(&description.access_method().content().as_ptr()));
        assert!(range.contains(&description.access_location().encoded().der().as_ptr()));
    }
    let GeneralNameValue::DirectoryName(name) = access
        .access_descriptions()
        .get(1)
        .unwrap()
        .access_location()
        .value()
    else {
        panic!("directory name expected")
    };
    let value = name
        .rdns()
        .first()
        .unwrap()
        .attributes()
        .first()
        .unwrap()
        .decoded();
    assert!(matches!(value, DecodedNameValue::Unicode(_)));
    assert_eq!(value.text(), Some("PII"));
    assert!(!format!("{access:?}").contains("private"));
    assert!(!format!("{access:?}").contains("PII"));
}
