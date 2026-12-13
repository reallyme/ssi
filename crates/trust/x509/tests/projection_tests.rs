// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Audit-facing X.509 projection and malicious DER tests.

use openssl::{
    asn1::{Asn1Object, Asn1OctetString, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, SubjectAlternativeName},
        X509Builder, X509Extension, X509NameBuilder,
    },
};
use reallyme_codec::base64::base64_to_bytes;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use reallyme_trust_x509::{
    certificate_identity_facts, parse_cert_der, parse_cert_pem, parse_chain_pem,
    CertificateExtensionKind, CertificatePolicyId, CertificateVersion, NameAttributeKind,
    NameAttributeValue, PublicKeyProfile, QcStatementId, QcType, SignatureAlgorithm, X509Error,
    X509ResourceLimit, MAX_X509_CERTIFICATE_DER_BYTES, MAX_X509_CERTIFICATE_PEM_BYTES,
    MAX_X509_CHAIN_PEM_BYTES, MAX_X509_EXTENSIONS, MAX_X509_OID_CHARS,
};

const QWAC_CERTIFICATE_DER_BASE64: &str = include_str!("fixtures/qwac_server_auth_cert.der.b64");

#[test]
fn projects_audit_facing_certificate_profile() {
    let der = base64_to_bytes(QWAC_CERTIFICATE_DER_BASE64.trim()).unwrap();
    let certificate = parse_cert_der(&der).unwrap();

    assert_eq!(certificate.profile.version, CertificateVersion::V3);
    assert_eq!(
        certificate.profile.public_key,
        PublicKeyProfile::Rsa { bits: 2048 }
    );
    assert_eq!(
        certificate.profile.signature_algorithm,
        SignatureAlgorithm::RsaPkcs1Sha256
    );
    assert!(certificate.profile.extensions.iter().any(|extension| {
        extension.kind == CertificateExtensionKind::BasicConstraints && extension.critical
    }));
    assert!(certificate.profile.subject.rdns.iter().any(|rdn| {
        rdn.attributes
            .iter()
            .any(|attribute| attribute.kind == NameAttributeKind::CommonName)
    }));
    assert_eq!(
        certificate.profile.certificate_policies,
        [CertificatePolicyId::QevcpWeb]
    );
    assert!(certificate
        .profile
        .qc_statement_ids
        .contains(&QcStatementId::Compliance));
    assert!(certificate
        .profile
        .qc_statement_ids
        .contains(&QcStatementId::Type));
    assert_eq!(certificate.profile.qc_types, [QcType::WebAuthentication]);
}

#[test]
fn preserves_distinct_subject_distinguished_and_alternative_names() {
    const DNS_NAME: &str = "alternate.example";
    const URI_NAME: &str = "https://alternate.example/id/%2F";
    const MAIL_NAME: &str = "identity@alternate.example";
    let der = certificate_with_projection(1, false, |builder| {
        let names = SubjectAlternativeName::new()
            .dns(DNS_NAME)
            .uri(URI_NAME)
            .email(MAIL_NAME)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(names).unwrap();
    });
    let certificate = parse_cert_der(&der).unwrap();
    let subject: Vec<_> = certificate
        .profile
        .subject
        .rdns
        .iter()
        .flat_map(|rdn| &rdn.attributes)
        .map(|attribute| (&attribute.kind, &attribute.value))
        .collect();
    assert_eq!(
        subject,
        [(
            &NameAttributeKind::CommonName,
            &NameAttributeValue::Text("projection.test".to_owned()),
        )]
    );
    assert_eq!(certificate.san_dns, [DNS_NAME]);
    assert_eq!(
        certificate.profile.subject_alternative_names.uris,
        [URI_NAME]
    );
    assert_eq!(
        certificate
            .profile
            .subject_alternative_names
            .email_addresses,
        [MAIL_NAME]
    );
}

#[test]
fn rejects_competing_subject_alternative_name_extensions() {
    let der = certificate_with_projection(1, false, |builder| {
        for dns in ["first.example", "second.example"] {
            let names = SubjectAlternativeName::new()
                .dns(dns)
                .build(&builder.x509v3_context(None, None))
                .unwrap();
            builder.append_extension(names).unwrap();
        }
    });
    assert!(matches!(
        parse_cert_der(&der),
        Err(X509Error::DuplicateExtension)
    ));
}

#[test]
fn rejects_trailing_der_data() {
    let mut der = base64_to_bytes(QWAC_CERTIFICATE_DER_BASE64.trim()).unwrap();
    der.push(0);

    assert_eq!(
        (parse_cert_der(&der)).err().map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );
}

#[test]
fn projects_bounded_trusted_list_identity_facts() {
    let der = base64_to_bytes(QWAC_CERTIFICATE_DER_BASE64.trim()).unwrap();
    let facts = certificate_identity_facts(&der).unwrap();

    assert!(!facts.subject_public_key_info_der.is_empty());
    assert_ne!(facts.derived_subject_key_identifier, [0; 20]);
    assert!(facts.rsa_modulus.is_some());
    assert!(facts.rsa_exponent.is_some());
    assert!(facts.ec_public_key.is_none());
}

#[test]
fn trusted_list_identity_projection_rejects_trailing_and_oversized_der() {
    let mut trailing = base64_to_bytes(QWAC_CERTIFICATE_DER_BASE64.trim()).unwrap();
    trailing.push(0);
    assert_eq!(
        (certificate_identity_facts(&trailing).err()).map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );

    let oversized = vec![0_u8; MAX_X509_CERTIFICATE_DER_BYTES + 1];
    assert_eq!(
        (certificate_identity_facts(&oversized).err()).map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateDerTooLarge
        )))
    );
}

#[test]
fn retains_zero_serial_number_for_legacy_anchor_policy_evaluation() {
    let der = certificate_with_extensions(false, true);
    let certificate = parse_cert_der(&der).unwrap();

    assert_eq!(certificate.serial, vec![0]);
}

#[test]
fn rejects_duplicate_extension_oids() {
    let der = certificate_with_extensions(true, false);

    assert_eq!(
        (parse_cert_der(&der)).err().map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::DuplicateExtension))
    );
}

#[test]
fn rejects_oversized_certificate_inputs_before_parsing() {
    let oversized_der = vec![0_u8; MAX_X509_CERTIFICATE_DER_BYTES + 1];
    assert_eq!(
        (parse_cert_der(&oversized_der))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateDerTooLarge
        )))
    );

    let oversized_pem = vec![b'A'; MAX_X509_CERTIFICATE_PEM_BYTES + 1];
    assert_eq!(
        (parse_cert_pem(&oversized_pem))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificatePemTooLarge
        )))
    );

    let oversized_bundle = vec![b'A'; MAX_X509_CHAIN_PEM_BYTES + 1];
    assert_eq!(
        (parse_chain_pem(&oversized_bundle))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificatePemBundleTooLarge
        )))
    );
}

fn certificate_with_extensions(duplicate_basic_constraints: bool, zero_serial: bool) -> Vec<u8> {
    certificate_with_projection(1, zero_serial, |builder| {
        builder
            .append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        if duplicate_basic_constraints {
            builder
                .append_extension(BasicConstraints::new().critical().build().unwrap())
                .unwrap();
        }
    })
}

fn certificate_with_projection(
    name_attributes: usize,
    zero_serial: bool,
    add_extensions: impl FnOnce(&mut X509Builder),
) -> Vec<u8> {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    for _ in 0..name_attributes {
        name.append_entry_by_nid(Nid::COMMONNAME, "projection.test")
            .unwrap();
    }
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial_value = if zero_serial { 0 } else { 1 };
    let serial = BigNum::from_u32(serial_value)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    add_extensions(&mut builder);
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

fn append_unknown_extension(builder: &mut X509Builder, identifier: &str) {
    let oid = Asn1Object::from_str(identifier).unwrap();
    let null_payload = Asn1OctetString::new_from_bytes(&[0x05, 0x00]).unwrap();
    let extension = X509Extension::new_from_der(&oid, false, &null_payload).unwrap();
    builder.append_extension(extension).unwrap();
}

#[test]
fn admits_certificate_projection_at_name_extension_and_oid_limits() {
    // Use the public input boundary to pin the attribute budget without
    // exporting an implementation constant solely for this regression.
    const NAME_ATTRIBUTE_LIMIT: usize = 128;
    const LAST_OID_PREFIX: &str = "1.2.10";
    let remaining_oid_chars = MAX_X509_OID_CHARS
        .checked_sub(LAST_OID_PREFIX.len())
        .unwrap();
    let long_oid = LAST_OID_PREFIX.to_owned() + &".1".repeat(remaining_oid_chars / 2);
    let last_short_extension = MAX_X509_EXTENSIONS.checked_sub(1).unwrap();
    let der = certificate_with_projection(NAME_ATTRIBUTE_LIMIT, false, |builder| {
        for suffix in 0..last_short_extension {
            append_unknown_extension(builder, &format!("1.3.6.1.4.1.55555.{suffix}"));
        }
        append_unknown_extension(builder, &long_oid);
    });
    let certificate = parse_cert_der(&der).unwrap();
    assert_eq!(long_oid.len(), MAX_X509_OID_CHARS);
    assert_eq!(certificate.profile.subject.rdns.len(), NAME_ATTRIBUTE_LIMIT);
    assert_eq!(certificate.profile.extensions.len(), MAX_X509_EXTENSIONS);

    let excessive_name =
        certificate_with_projection(NAME_ATTRIBUTE_LIMIT.checked_add(1).unwrap(), false, |_| {});
    assert!(matches!(
        parse_cert_der(&excessive_name),
        Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::TooManyNameAttributes
        ))
    ));

    let excessive_extensions = certificate_with_projection(1, false, |builder| {
        for suffix in 0..=MAX_X509_EXTENSIONS {
            append_unknown_extension(builder, &format!("1.3.6.1.4.1.55555.{suffix}"));
        }
    });
    assert!(matches!(
        parse_cert_der(&excessive_extensions),
        Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::TooManyExtensions
        ))
    ));

    let excessive_oid = certificate_with_projection(1, false, |builder| {
        let longer_oid = long_oid + ".1";
        append_unknown_extension(builder, &longer_oid);
    });
    assert!(matches!(
        parse_cert_der(&excessive_oid),
        Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::ObjectIdentifierTooLong
        ))
    ));
}
