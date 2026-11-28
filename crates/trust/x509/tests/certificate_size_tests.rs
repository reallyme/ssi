// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent signatures and exact DER boundaries for certificate extraction.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::unwrap_used)]

use asn1_rs::{BitString, FromDer, OctetString, Sequence, Set, ToDer, Utf8String};
use openssl::{
    asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    x509::{X509Builder, X509Extension, X509NameBuilder, X509},
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use reallyme_trust_x509::{
    certificate_subject_public_key_info, parse_cert_der, parse_subject_public_key_info_der,
    validate_certificate_der, validate_x509_name_der, X509Error, X509ResourceLimit,
    MAX_X509_CERTIFICATE_DER_BYTES,
};

const COMPONENT_LIMIT_BYTES: usize = 16 * 1024;
const CERTIFICATE_SIZE_PROBE_MARGIN: usize = 1024;
const OID_TEST_PADDING: &str = "1.3.6.1.4.1.55555.1";

fn sign_with_padding(key: &PKey<Private>, padding_bytes: usize) -> X509 {
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Certificate size boundary")
        .unwrap();
    let name = name.build();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(1_900_000_000).unwrap())
        .unwrap();

    // An unknown noncritical extension carries well-formed DER padding, so
    // certificate size varies independently of the small, ordinary SPKI.
    let padding = vec![0; padding_bytes];
    let value = OctetString::from(padding.as_slice()).to_der_vec().unwrap();
    let value = Asn1OctetString::new_from_bytes(&value).unwrap();
    let oid = Asn1Object::from_str(OID_TEST_PADDING).unwrap();
    builder
        .append_extension(X509Extension::new_from_der(&oid, false, &value).unwrap())
        .unwrap();
    // Ed25519's fixed-size signature makes exact boundary fixtures stable;
    // variable-size ECDSA DER signatures would make padding adjustment flaky.
    builder.sign(key, MessageDigest::null()).unwrap();
    builder.build()
}

fn signed_certificate_of_size(size: usize) -> Vec<u8> {
    let key = PKey::generate_ed25519().unwrap();
    let probe_padding = size.checked_sub(CERTIFICATE_SIZE_PROBE_MARGIN).unwrap();
    let probe = sign_with_padding(&key, probe_padding).to_der().unwrap();
    let padding = probe_padding
        .checked_add(size.checked_sub(probe.len()).unwrap())
        .unwrap();
    let certificate = sign_with_padding(&key, padding);
    assert!(certificate.verify(&key).unwrap());
    let der = certificate.to_der().unwrap();
    assert_eq!(der.len(), size);
    der
}

#[test]
fn signed_large_certificates_agree_with_the_shared_parser_and_spki_projection() {
    for size in [
        COMPONENT_LIMIT_BYTES.checked_add(1).unwrap(),
        32 * 1024,
        MAX_X509_CERTIFICATE_DER_BYTES,
    ] {
        let der = signed_certificate_of_size(size);
        let parsed = parse_cert_der(&der).unwrap();
        let expected = parse_subject_public_key_info_der(&parsed.spki_der).unwrap();
        assert!(!expected.public_key.is_empty());
        assert_eq!(certificate_subject_public_key_info(&der), Ok(expected));
        assert!(validate_certificate_der(&der));
    }
}

#[test]
fn signed_one_over_certificate_returns_the_shared_resource_limit() {
    let der = signed_certificate_of_size(MAX_X509_CERTIFICATE_DER_BYTES.checked_add(1).unwrap());
    let expected = X509Error::ResourceLimitExceeded(X509ResourceLimit::CertificateDerTooLarge);
    assert_eq!(certificate_subject_public_key_info(&der), Err(expected));
    assert_eq!(parse_cert_der(&der), Err(expected));
    assert!(!validate_certificate_der(&der));
}

#[test]
fn expanded_certificate_bound_preserves_strict_der_admission() {
    let mut der = signed_certificate_of_size(32 * 1024);
    let last = der.pop().unwrap();
    assert_eq!(
        (certificate_subject_public_key_info(&der))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );
    assert!(!validate_certificate_der(&der));
    der.push(last);
    der.push(0);
    assert_eq!(
        (certificate_subject_public_key_info(&der))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );
    assert!(!validate_certificate_der(&der));
    assert_eq!(
        (certificate_subject_public_key_info(&[]))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );
}

#[test]
fn standalone_spki_and_name_keep_their_smaller_component_bound() {
    let bytes = vec![0; COMPONENT_LIMIT_BYTES];
    let algorithm = asn1_rs::oid!(1.3.6 .1 .4 .1 .55555 .2)
        .to_der_vec()
        .unwrap();
    let mut spki = Sequence::new(algorithm.into()).to_der_vec().unwrap();
    spki.extend_from_slice(&BitString::new(0, &bytes).to_der_vec().unwrap());
    let spki = Sequence::new(spki.into()).to_der_vec().unwrap();
    assert!(x509_parser::x509::SubjectPublicKeyInfo::from_der(&spki).is_ok());
    assert_eq!(
        (parse_subject_public_key_info_der(&spki))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );

    let name_text = "a".repeat(COMPONENT_LIMIT_BYTES);
    let mut attribute = asn1_rs::oid!(2.5.4 .3).to_der_vec().unwrap();
    attribute.extend_from_slice(&Utf8String::new(&name_text).to_der_vec().unwrap());
    let attribute = Sequence::new(attribute.into()).to_der_vec().unwrap();
    let rdn = Set::new(attribute.into()).to_der_vec().unwrap();
    let name = Sequence::new(rdn.into()).to_der_vec().unwrap();
    assert!(x509_parser::x509::X509Name::from_der(&name).is_ok());
    assert!(!validate_x509_name_der(&name));
}
