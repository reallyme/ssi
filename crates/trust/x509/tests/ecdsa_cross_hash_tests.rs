// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent public certificate vectors exercise the complete NIST matrix.

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use reallyme_trust_x509::{
    parse_cert_der, verify_chain_signatures_pure_rust, X509Chain, X509Error, X509SignatureFailure,
};
use x509_parser::{certificate::X509Certificate, prelude::FromDer};

struct Fixture {
    name: &'static str,
    root_low: &'static [u8],
    root_high: &'static [u8],
    child_low: &'static [u8],
    child_high: &'static [u8],
}

macro_rules! fixture {
    ($curve:literal, $hash:literal) => {
        Fixture {
            name: concat!($curve, "/", $hash),
            root_low: include_bytes!(concat!(
                "fixtures/ecdsa/matrix/",
                $curve,
                "-",
                $hash,
                "-iaca-low.der"
            )),
            root_high: include_bytes!(concat!(
                "fixtures/ecdsa/matrix/",
                $curve,
                "-",
                $hash,
                "-iaca-high.der"
            )),
            child_low: include_bytes!(concat!(
                "fixtures/ecdsa/matrix/",
                $curve,
                "-",
                $hash,
                "-signer-low.der"
            )),
            child_high: include_bytes!(concat!(
                "fixtures/ecdsa/matrix/",
                $curve,
                "-",
                $hash,
                "-signer-high.der"
            )),
        }
    };
}

const FIXTURES: &[Fixture] = &[
    fixture!("p256", "sha256"),
    fixture!("p256", "sha384"),
    fixture!("p256", "sha512"),
    fixture!("p384", "sha256"),
    fixture!("p384", "sha384"),
    fixture!("p384", "sha512"),
    fixture!("p521", "sha256"),
    fixture!("p521", "sha384"),
    fixture!("p521", "sha512"),
];

fn verify(child: &[u8], root: &[u8]) -> Result<(), X509Error> {
    verify_chain_signatures_pure_rust(&X509Chain {
        certs: vec![
            parse_cert_der(child).unwrap(),
            parse_cert_der(root).unwrap(),
        ],
    })
}

fn replace_once(bytes: &[u8], original: &[u8], replacement: &[u8]) -> Vec<u8> {
    assert_eq!(original.len(), replacement.len());
    let offset = bytes
        .windows(original.len())
        .position(|part| part == original)
        .unwrap();
    let end = offset.checked_add(original.len()).unwrap();
    let mut changed = bytes.to_vec();
    changed
        .get_mut(offset..end)
        .unwrap()
        .copy_from_slice(replacement);
    changed
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn all_nine_issuer_curve_hash_pairs_verify_low_and_high_s_links_and_anchors() {
    // Python cryptography/OpenSSL signs these fixtures independently of the
    // shared Rust primitive. The child key is P-256 in every certificate.
    for fixture in FIXTURES {
        for root in [fixture.root_low, fixture.root_high] {
            for child in [fixture.child_low, fixture.child_high] {
                assert_eq!(verify(child, root), Ok(()), "{}", fixture.name);
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn spki_helpers_identify_actual_curves_and_reject_non_octet_aligned_keys() {
    use reallyme_trust_x509::{
        certificate_subject_public_key_info, parse_subject_public_key_info_der,
        SubjectPublicKeyAlgorithm,
    };
    for (index, fixture) in FIXTURES.iter().enumerate() {
        let (_, certificate) = X509Certificate::from_der(fixture.root_low).unwrap();
        let spki = certificate.public_key();
        let expected = match index / 3 {
            0 => SubjectPublicKeyAlgorithm::P256,
            1 => SubjectPublicKeyAlgorithm::P384,
            _ => SubjectPublicKeyAlgorithm::P521,
        };
        assert_eq!(
            certificate_subject_public_key_info(fixture.root_low)
                .unwrap()
                .algorithm,
            expected
        );
        assert_eq!(
            parse_subject_public_key_info_der(spki.raw)
                .unwrap()
                .algorithm,
            expected
        );
        for (bytes, whole_certificate) in [(spki.raw, false), (fixture.root_low, true)] {
            let public_key = spki.subject_public_key.data.as_ref();
            let offset = bytes
                .windows(public_key.len())
                .position(|part| part == public_key)
                .unwrap();
            let mut changed = bytes.to_vec();
            *changed.get_mut(offset.checked_sub(1).unwrap()).unwrap() = 1;
            let last = offset
                .checked_add(public_key.len())
                .unwrap()
                .checked_sub(1)
                .unwrap();
            *changed.get_mut(last).unwrap() &= 0xfe;
            let result = if whole_certificate {
                certificate_subject_public_key_info(&changed)
            } else {
                parse_subject_public_key_info_der(&changed)
            };
            assert_eq!(
                (result).err().map(IdentityReason::from),
                Some(IdentityReason::from(X509Error::InvalidDer))
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn matrix_rejects_altered_tbs_keys_hashes_and_signatures() {
    let invalid: Result<(), IdentityReason> = Err(IdentityReason::from(
        X509Error::SignatureFailed(X509SignatureFailure::InvalidSignature),
    ));
    for (index, fixture) in FIXTURES.iter().enumerate() {
        let changed_tbs = replace_once(
            fixture.child_low,
            b"Cross Hash Document Signer",
            b"Cross Hash document Signer",
        );
        assert_eq!(
            (verify(&changed_tbs, fixture.root_low)).map_err(IdentityReason::from),
            invalid,
            "{}",
            fixture.name
        );

        // The adjacent hash fixture uses a different key on the same curve,
        // with the same issuer Name and valid self-signature.
        let next = index.checked_add(1).unwrap();
        let wrong_key_index = if next % 3 == 0 {
            index.checked_sub(2).unwrap()
        } else {
            next
        };
        let wrong_key = FIXTURES.get(wrong_key_index).unwrap();
        assert_eq!(
            (verify(fixture.child_low, wrong_key.root_low)).map_err(IdentityReason::from),
            invalid,
            "{}",
            fixture.name
        );

        for change_anchor in [false, true] {
            let der = if change_anchor {
                fixture.root_low
            } else {
                fixture.child_low
            };
            let mut tampered = der.to_vec();
            *tampered.last_mut().unwrap() ^= 1;
            let result = if change_anchor {
                verify(fixture.child_low, &tampered)
            } else {
                verify(&tampered, fixture.root_low)
            };
            assert_eq!(
                (result).map_err(IdentityReason::from),
                invalid,
                "{}",
                fixture.name
            );
        }

        let (_, child) = X509Certificate::from_der(fixture.child_low).unwrap();
        let signature = child.signature_value.data.as_ref();
        let mut invalid_der = signature.to_vec();
        *invalid_der.first_mut().unwrap() = 0x31;
        let malformed = replace_once(fixture.child_low, signature, &invalid_der);
        assert_eq!(
            (verify(&malformed, fixture.root_low)).map_err(IdentityReason::from),
            invalid,
            "{}",
            fixture.name
        );

        let mut zero_r = signature.to_vec();
        // Keep the public signature's envelope length and integer sign while
        // replacing r with zero. Only Crypto interprets the resulting signature
        // during verification; this mutation does not normalize received DER.
        let first_integer = zero_r
            .windows(2)
            .position(|part| part.first() == Some(&2))
            .unwrap();
        let length_index = first_integer.checked_add(1).unwrap();
        let first = length_index.checked_add(1).unwrap();
        let end = first
            .checked_add(usize::from(*zero_r.get(length_index).unwrap()))
            .unwrap();
        zero_r.get_mut(first..end).unwrap().fill(0);
        let malformed = replace_once(fixture.child_low, signature, &zero_r);
        assert_eq!(
            (verify(&malformed, fixture.root_low)).map_err(IdentityReason::from),
            invalid,
            "{}",
            fixture.name
        );

        let oid = b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03";
        let mut wrong_hash = fixture.child_low.to_vec();
        for offset in fixture
            .child_low
            .windows(oid.len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == oid).then_some(offset))
        {
            let suffix = offset.checked_add(oid.len()).unwrap();
            let suffix = wrong_hash.get_mut(suffix).unwrap();
            *suffix = if *suffix == 2 { 3 } else { 2 };
        }
        // Inner and outer identifiers still agree; their newly declared hash
        // must be used rather than inferred from the actual issuer curve.
        assert_eq!(
            (verify(&wrong_hash, fixture.root_low)).map_err(IdentityReason::from),
            invalid,
            "{}",
            fixture.name
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn independent_openssl_verifier_confirms_every_fixture_and_s_twin() {
    use openssl::{
        bn::{BigNum, BigNumContext},
        ecdsa::EcdsaSig,
        x509::X509,
    };

    for fixture in FIXTURES {
        let root = X509::from_der(fixture.root_low).unwrap();
        let key = root.public_key().unwrap();
        let ec_key = key.ec_key().unwrap();
        let mut order = BigNum::new().unwrap();
        let mut context = BigNumContext::new().unwrap();
        ec_key.group().order(&mut order, &mut context).unwrap();
        let mut half_order = BigNum::new().unwrap();
        half_order.rshift1(&order).unwrap();
        for (der, high) in [
            (fixture.root_low, false),
            (fixture.root_high, true),
            (fixture.child_low, false),
            (fixture.child_high, true),
        ] {
            let certificate = X509::from_der(der).unwrap();
            assert!(certificate.verify(&key).unwrap(), "{}", fixture.name);
            let signature = EcdsaSig::from_der(certificate.signature().as_slice()).unwrap();
            assert_eq!(signature.s() > &half_order, high, "{}", fixture.name);
        }
    }
}
