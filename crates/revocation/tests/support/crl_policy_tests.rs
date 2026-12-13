// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::x509::extension::AuthorityKeyIdentifier;
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};
use reallyme_revocation::crl_openssl::{
    parse_crl_der_with_policy, CrlChecker, CrlError, CrlVerificationProfile, ParsedOpenSslCrl,
    MAX_CRL_DISTRIBUTION_POINT_NAMES, MAX_CRL_DISTRIBUTION_POINT_URI_BYTES,
};
use reallyme_revocation::{StatusCheckError, StatusChecker, X509Certificate};
use reallyme_trust_x509::parse_cert_der;

use super::crl_builder::{
    build_crl, ecdsa_sha256_identifier, integer, name_der, test_ca, tlv, CrlSpec, Entry, Extension,
    TestCa, NEXT_UPDATE, OID_AUTHORITY_KEY_IDENTIFIER, OID_CERTIFICATE_ISSUER, OID_CRL_NUMBER,
    OID_DELTA_CRL_INDICATOR, OID_ISSUING_DISTRIBUTION_POINT, OID_REASON_CODE, OID_UNKNOWN,
    THIS_UPDATE,
};

const URI_A: &str = "https://issuer.example/crl/a";
const URI_B: &str = "https://issuer.example/crl/b";

fn named_dp(uri: &[u8]) -> Vec<u8> {
    tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri)))
}

fn idp(critical: bool, scope: Vec<u8>) -> Extension {
    Extension::new(OID_ISSUING_DISTRIBUTION_POINT, critical, tlv(0x30, &scope))
}

fn authority_key(ca: &TestCa) -> Extension {
    let ski = ca.cert.subject_key_id().unwrap().as_slice();
    Extension::new(
        OID_AUTHORITY_KEY_IDENTIFIER,
        false,
        tlv(0x30, &tlv(0x80, ski)),
    )
}

fn complete_spec(ca: &TestCa) -> CrlSpec {
    CrlSpec {
        extensions: vec![authority_key(ca), Extension::crl_number()],
        entries: vec![Entry {
            serial: vec![5],
            extensions: vec![],
        }],
        ..CrlSpec::default()
    }
}

fn verify(
    ca: &TestCa,
    spec: &CrlSpec,
    profile: CrlVerificationProfile,
) -> Result<ParsedOpenSslCrl, CrlError> {
    parse_crl_der_with_policy(&build_crl(ca, spec), &ca.cert.to_der().unwrap(), profile)
}

fn signer(ca: &TestCa, serial: u32, point: Option<Vec<u8>>) -> X509Certificate {
    signer_with_issuer_name(ca, serial, point, ca.cert.subject_name())
}

fn signer_with_issuer_name(
    ca: &TestCa,
    serial: u32,
    point: Option<Vec<u8>>,
    issuer_name: &openssl::x509::X509NameRef,
) -> X509Certificate {
    let mut subject = X509NameBuilder::new().unwrap();
    subject
        .append_entry_by_text("CN", "Test document signer")
        .unwrap();
    let mut signer = X509Builder::new().unwrap();
    signer.set_version(2).unwrap();
    signer
        .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    signer.set_issuer_name(issuer_name).unwrap();
    signer.set_subject_name(&subject.build()).unwrap();
    signer
        .set_not_before(&Asn1Time::from_unix(THIS_UPDATE).unwrap())
        .unwrap();
    signer
        .set_not_after(&Asn1Time::from_unix(NEXT_UPDATE).unwrap())
        .unwrap();
    let leaf = test_ca("Test subject key");
    signer.set_pubkey(&leaf.key).unwrap();
    let aki = AuthorityKeyIdentifier::new()
        .keyid(true)
        .build(&signer.x509v3_context(Some(&ca.cert), None))
        .unwrap();
    signer.append_extension(aki).unwrap();
    if let Some(point) = point {
        let oid = Asn1Object::from_str("2.5.29.31").unwrap();
        let value = Asn1OctetString::new_from_bytes(&tlv(0x30, &tlv(0x30, &point))).unwrap();
        let extension = X509Extension::new_from_der(&oid, false, &value).unwrap();
        signer.append_extension(extension).unwrap();
    }
    signer.sign(&ca.key, MessageDigest::sha256()).unwrap();
    parse_cert_der(&signer.build().to_der().unwrap()).unwrap()
}

#[test]
fn named_scope_applies_to_the_original_certificate_and_signed_serials() {
    let ca = test_ca("Test IACA");
    let now = u64::try_from(THIS_UPDATE).unwrap();
    let mut spec = complete_spec(&ca);
    spec.extensions.push(idp(true, named_dp(URI_A.as_bytes())));

    assert_eq!(
        verify(&ca, &spec, CrlVerificationProfile::CompleteIssuer).unwrap_err(),
        CrlError::UnsupportedScope
    );
    let evidence = verify(&ca, &spec, CrlVerificationProfile::NamedUri).unwrap();
    let scope = evidence.issuing_distribution_point().unwrap();
    assert!(scope.critical);
    assert_eq!(scope.uri.first().unwrap().as_ref(), URI_A);
    assert!(!format!("{evidence:?}").contains(URI_A));
    let checker = CrlChecker::new(vec![evidence]).with_allowed_skew_secs(0);
    let revoked = signer(&ca, 5, Some(named_dp(URI_A.as_bytes())));
    let unlisted = signer(&ca, 6, Some(named_dp(URI_A.as_bytes())));
    let mut other = signer(&ca, 5, Some(named_dp(URI_B.as_bytes())));
    other.profile.crl_distribution_point_uris = vec![URI_A.to_owned()];
    assert_eq!(checker.check(&revoked, now), Err(StatusCheckError::Revoked));
    assert_eq!(checker.check(&unlisted, now), Ok(()));
    assert_eq!(
        checker.check(&other, now),
        Err(StatusCheckError::Unavailable)
    );
    assert_eq!(
        checker.check(&signer(&ca, 5, None), now),
        Err(StatusCheckError::Unavailable)
    );
    assert_eq!(
        checker.check(
            &unlisted,
            u64::try_from(NEXT_UPDATE).unwrap().checked_add(1).unwrap()
        ),
        Err(StatusCheckError::Expired)
    );

    let mut tampered = build_crl(&ca, &spec);
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        parse_crl_der_with_policy(
            &tampered,
            &ca.cert.to_der().unwrap(),
            CrlVerificationProfile::NamedUri
        )
        .unwrap_err(),
        CrlError::BadSignature
    );
}

#[test]
fn compatibility_keeps_noncritical_scope_and_requires_direct_all_reason_certificate_points() {
    let ca = test_ca("Test IACA");
    let now = u64::try_from(THIS_UPDATE).unwrap();
    let mut spec = complete_spec(&ca);
    spec.extensions.push(idp(false, named_dp(URI_A.as_bytes())));
    assert_eq!(
        verify(&ca, &spec, CrlVerificationProfile::NamedUri).unwrap_err(),
        CrlError::UnsupportedScope
    );
    let evidence = verify(&ca, &spec, CrlVerificationProfile::NamedUriAllowNoncritical).unwrap();
    assert!(!evidence.issuing_distribution_point().unwrap().critical);
    let checker = CrlChecker::new(vec![evidence]);
    assert_eq!(
        checker.check(&signer(&ca, 6, Some(named_dp(URI_A.as_bytes()))), now),
        Ok(())
    );

    let mut partitioned = named_dp(URI_A.as_bytes());
    partitioned.extend(tlv(0x81, &[0]));
    let mut delegated = named_dp(URI_A.as_bytes());
    delegated.extend(tlv(
        0xa2,
        &tlv(0xa4, &ca.cert.subject_name().to_der().unwrap()),
    ));
    for point in [
        partitioned,
        delegated,
        named_dp(URI_B.as_bytes()),
        named_dp(b"https://ISSUER.example/crl/a"),
    ] {
        assert_eq!(
            checker.check(&signer(&ca, 6, Some(point)), now),
            Err(StatusCheckError::Unavailable)
        );
    }
}

#[test]
fn malformed_and_forbidden_idp_scope_is_rejected() {
    let ca = test_ca("Test IACA");
    let mut duplicate_name = named_dp(URI_A.as_bytes());
    duplicate_name.extend(named_dp(URI_B.as_bytes()));
    let mut past_limit = Vec::new();
    for _ in 0..=MAX_CRL_DISTRIBUTION_POINT_NAMES {
        past_limit.extend(tlv(0x86, URI_A.as_bytes()));
    }
    let mut long_uri = URI_A.as_bytes().to_vec();
    long_uri.resize(
        MAX_CRL_DISTRIBUTION_POINT_URI_BYTES.checked_add(1).unwrap(),
        b'a',
    );

    for (scope, expected) in [
        (vec![], CrlError::InvalidCrl),
        (duplicate_name, CrlError::InvalidCrl),
        (tlv(0xa0, &tlv(0xa0, &[])), CrlError::InvalidCrl),
        (named_dp(b"relative/path"), CrlError::InvalidCrl),
        (named_dp(b"https:"), CrlError::InvalidCrl),
        (
            named_dp(b"https://issuer.example/\\bad"),
            CrlError::InvalidCrl,
        ),
        (
            named_dp(b"https://issuer.example/a%ZZ"),
            CrlError::InvalidCrl,
        ),
        (
            named_dp(b"https://issuer.example/\xff"),
            CrlError::InvalidCrl,
        ),
        (named_dp(&long_uri), CrlError::TooLarge),
        (tlv(0xa0, &tlv(0xa0, &past_limit)), CrlError::TooLarge),
        (tlv(0xa0, &tlv(0xa1, &[])), CrlError::UnsupportedScope),
        (
            tlv(0xa0, &tlv(0xa0, &tlv(0x82, b"issuer.example"))),
            CrlError::UnsupportedScope,
        ),
    ] {
        let mut spec = complete_spec(&ca);
        spec.extensions.push(idp(true, scope));
        assert_eq!(
            verify(&ca, &spec, CrlVerificationProfile::NamedUri).unwrap_err(),
            expected
        );
    }

    for field in [
        tlv(0x81, &[0xff]),
        tlv(0x82, &[0xff]),
        tlv(0x83, &[6, 0x40]),
        tlv(0x84, &[0xff]),
        tlv(0x85, &[0xff]),
    ] {
        let mut scope = named_dp(URI_A.as_bytes());
        scope.extend(field);
        let mut spec = complete_spec(&ca);
        spec.extensions.push(idp(true, scope));
        assert_eq!(
            verify(&ca, &spec, CrlVerificationProfile::NamedUri).unwrap_err(),
            CrlError::UnsupportedScope
        );
    }
}

#[test]
fn strict_mdl_requires_a_complete_v2_list_with_exact_name_and_ecdsa_identifiers() {
    let ca = test_ca("Test IACA");
    let now = u64::try_from(THIS_UPDATE).unwrap();
    let profile = CrlVerificationProfile::IsoMdl;
    let spec = complete_spec(&ca);
    let evidence = verify(&ca, &spec, profile).unwrap();
    assert_eq!(evidence.crl_number(), Some(&[1][..]));
    assert_eq!(evidence.this_update_unix(), now);
    assert!(evidence.issuing_distribution_point().is_none());
    let checker = CrlChecker::new(vec![evidence]);
    assert_eq!(
        checker.check(&signer(&ca, 5, None), now),
        Err(StatusCheckError::Revoked)
    );
    assert_eq!(checker.check(&signer(&ca, 6, None), now), Ok(()));

    let equivalent_der = name_der("test iaca");
    let equivalent = openssl::x509::X509Name::from_der(&equivalent_der).unwrap();
    assert_eq!(
        checker.check(&signer_with_issuer_name(&ca, 6, None, &equivalent), now),
        Err(StatusCheckError::Unavailable)
    );
    let equivalent_crl = CrlSpec {
        issuer_name_der: Some(equivalent_der),
        ..spec.clone()
    };
    assert!(verify(&ca, &equivalent_crl, CrlVerificationProfile::CompleteIssuer).is_ok());
    assert_eq!(
        verify(&ca, &equivalent_crl, profile).unwrap_err(),
        CrlError::IssuerMismatch
    );

    let v1 = CrlSpec {
        version: None,
        ..spec.clone()
    };
    assert_eq!(
        verify(&ca, &v1, profile).unwrap_err(),
        CrlError::Unsupported
    );
    let null = ecdsa_sha256_identifier(&[5, 0]);
    let mismatch = CrlSpec {
        outer_algorithm: Some(null.clone()),
        ..spec.clone()
    };
    let parameters = CrlSpec {
        inner_algorithm: Some(null.clone()),
        outer_algorithm: Some(null),
        ..spec
    };
    assert_eq!(
        verify(&ca, &mismatch, profile).unwrap_err(),
        CrlError::Unsupported
    );
    assert_eq!(
        verify(&ca, &parameters, profile).unwrap_err(),
        CrlError::Unsupported
    );
}

#[test]
fn strict_mdl_accepts_only_noncritical_aki_and_crl_number_extensions() {
    let ca = test_ca("Test IACA");
    let profile = CrlVerificationProfile::IsoMdl;
    let spec = complete_spec(&ca);
    for extension in [
        idp(true, named_dp(URI_A.as_bytes())),
        Extension::new(OID_DELTA_CRL_INDICATOR, true, integer(&[1])),
        Extension::new(OID_UNKNOWN, false, vec![5, 0]),
    ] {
        let mut extra = spec.clone();
        extra.extensions.push(extension);
        assert_eq!(
            verify(&ca, &extra, profile).unwrap_err(),
            CrlError::UnsupportedScope
        );
    }
    for oid in [OID_AUTHORITY_KEY_IDENTIFIER, OID_CRL_NUMBER] {
        let mut missing = spec.clone();
        missing.extensions.retain(|ext| ext.oid != oid);
        assert_eq!(
            verify(&ca, &missing, profile).unwrap_err(),
            CrlError::UnsupportedScope
        );
        let mut critical = spec.clone();
        critical
            .extensions
            .iter_mut()
            .find(|ext| ext.oid == oid)
            .unwrap()
            .critical = true;
        assert_eq!(
            verify(&ca, &critical, profile).unwrap_err(),
            CrlError::UnsupportedScope
        );
    }
    let mut wrong = spec.clone();
    wrong.extensions = vec![
        Extension::new(
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            tlv(0x30, &tlv(0x80, &[0xff])),
        ),
        Extension::crl_number(),
    ];
    assert_eq!(
        verify(&ca, &wrong, profile).unwrap_err(),
        CrlError::IssuerMismatch
    );

    for extension in [
        Extension::new(OID_REASON_CODE, false, vec![0x0a, 1, 1]),
        Extension::new(OID_UNKNOWN, false, vec![5, 0]),
        Extension::new(
            OID_CERTIFICATE_ISSUER,
            true,
            tlv(0x30, &tlv(0x82, b"issuer.example")),
        ),
    ] {
        let mut extra = spec.clone();
        extra
            .entries
            .first_mut()
            .unwrap()
            .extensions
            .push(extension);
        assert_eq!(
            verify(&ca, &extra, profile).unwrap_err(),
            CrlError::UnsupportedScope
        );
    }
}

#[test]
fn authenticated_number_and_time_leave_revision_acceptance_to_the_deployment() {
    let ca = test_ca("Test IACA");
    let mut spec = complete_spec(&ca);
    for number in [[0x80; 20].as_slice(), &[2], &[0]] {
        spec.extensions = vec![
            authority_key(&ca),
            Extension::new(OID_CRL_NUMBER, false, integer(number)),
        ];
        let evidence = verify(&ca, &spec, CrlVerificationProfile::IsoMdl).unwrap();
        assert_eq!(evidence.crl_number(), Some(number));
        assert_eq!(
            evidence.this_update_unix(),
            u64::try_from(THIS_UPDATE).unwrap()
        );
    }
}

#[test]
fn named_scope_retains_all_uri_alternatives_and_still_rejects_delta_evidence() {
    let ca = test_ca("Test IACA");
    let mut names = tlv(0x86, URI_A.as_bytes());
    names.extend(tlv(0x86, URI_B.as_bytes()));
    let mut spec = complete_spec(&ca);
    spec.extensions
        .push(idp(true, tlv(0xa0, &tlv(0xa0, &names))));
    let profile = CrlVerificationProfile::NamedUri;
    let evidence = verify(&ca, &spec, profile).unwrap();
    let scope = evidence.issuing_distribution_point().unwrap();
    let names: Vec<&str> = scope.uri.iter().map(AsRef::as_ref).collect();
    assert_eq!(names, [URI_A, URI_B]);
    assert_eq!(
        CrlChecker::new(vec![evidence]).check(
            &signer(&ca, 6, Some(named_dp(URI_B.as_bytes()))),
            u64::try_from(THIS_UPDATE).unwrap(),
        ),
        Ok(())
    );

    spec.extensions
        .push(Extension::new(OID_DELTA_CRL_INDICATOR, true, integer(&[1])));
    assert_eq!(
        verify(&ca, &spec, profile).unwrap_err(),
        CrlError::UnsupportedScope
    );
}

#[test]
fn signed_extension_wrappers_require_canonical_criticality() {
    let ca = test_ca("CRL wrapper test IACA");
    let cases = [
        (
            CrlVerificationProfile::NamedUriAllowNoncritical,
            idp(false, named_dp(URI_A.as_bytes())),
        ),
        (CrlVerificationProfile::IsoMdl, Extension::crl_number()),
    ];
    for (profile, extension) in cases {
        let mut spec = complete_spec(&ca);
        spec.extensions
            .retain(|existing| existing.oid != extension.oid);
        spec.extensions.push(extension.clone());
        assert!(verify(&ca, &spec, profile).is_ok());

        // FALSE is a default and must be omitted. TRUE must have all bits set
        // in DER, even if a certificate library decodes another byte as true.
        for invalid in [0x00, 0x01] {
            let mut malformed = extension.clone();
            malformed.encoded_critical = Some(vec![invalid]);
            let slot = spec.extensions.last_mut().unwrap();
            *slot = malformed;
            assert_eq!(
                verify(&ca, &spec, profile).unwrap_err(),
                CrlError::InvalidCrl
            );
        }
    }
}

#[test]
fn signed_crl_times_require_utc_seconds() {
    let ca = test_ca("CRL time test IACA");
    let mut spec = complete_spec(&ca);
    for time in [
        tlv(0x17, b"2601040000Z"),
        tlv(0x17, b"260104000000+0000"),
        tlv(0x18, b"20260104000000.5Z"),
    ] {
        spec.this_update_der = Some(time);
        assert_eq!(
            verify(&ca, &spec, CrlVerificationProfile::IsoMdl).unwrap_err(),
            CrlError::InvalidTime
        );
    }
}

#[test]
fn signed_reason_codes_require_a_single_defined_enumeration() {
    let ca = test_ca("CRL reason test IACA");
    let mut spec = complete_spec(&ca);
    spec.extensions.push(idp(true, named_dp(URI_A.as_bytes())));
    spec.entries.clear();
    let now = u64::try_from(THIS_UPDATE).unwrap();
    for (reason, status) in [
        (1, StatusCheckError::Revoked),
        (6, StatusCheckError::Suspended),
    ] {
        spec.entries = vec![Entry {
            serial: vec![5],
            extensions: vec![Extension::new(OID_REASON_CODE, false, tlv(0x0a, &[reason]))],
        }];
        let evidence = verify(&ca, &spec, CrlVerificationProfile::NamedUri).unwrap();
        let checker = CrlChecker::new(vec![evidence]);
        assert_eq!(
            checker.check(&signer(&ca, 5, Some(named_dp(URI_A.as_bytes()))), now),
            Err(status)
        );
    }
    for invalid in [
        vec![0x0a, 1, 6, 0x05, 0],
        tlv(0x0a, &[7]),
        tlv(0x0a, &[0, 6]),
    ] {
        spec.entries = vec![Entry {
            serial: vec![5],
            extensions: vec![Extension::new(OID_REASON_CODE, false, invalid)],
        }];
        assert_eq!(
            verify(&ca, &spec, CrlVerificationProfile::NamedUri).unwrap_err(),
            CrlError::InvalidCrl
        );
    }
}
