// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(clippy::unwrap_used)]

//! Cross-runtime DER vectors for X.509 ECDSA signatures.

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use reallyme_trust_x509::{
    parse_cert_der, verify_chain_signatures_pure_rust, PublicKeyProfile, X509Chain, X509Error,
    X509SignatureFailure,
};

struct CurveFixture {
    iaca: &'static [u8],
    signer: &'static [u8],
    alternate_iaca: &'static [u8],
    signer_with_null_parameters: &'static [u8],
    signature_oid_der: &'static [u8],
    curve_oid_der: &'static [u8],
}

const P256_CURVE_OID: &str = "1.2.840.10045.3.1.7";
const P384_CURVE_OID_DER: &[u8] = b"\x06\x05\x2b\x81\x04\x00\x22";
const P521_CURVE_OID_DER: &[u8] = b"\x06\x05\x2b\x81\x04\x00\x23";
const EC_PUBLIC_KEY_OID_DER: &[u8] = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
const OTHER_PUBLIC_KEY_OID_DER: &[u8] = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x02";
const ECDSA_SHA384_OID_DER: &[u8] = b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03";
const ECDSA_SHA512_OID_DER: &[u8] = b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x04";

// OpenSSL signed the synthetic certificate pairs independently of the verifier.
// Both valid certificates in each pair contain a high-S signature. The NULL
// fixtures were signed over a TBS containing the same NULL as the outer field.
const P384: CurveFixture = CurveFixture {
    iaca: include_bytes!("fixtures/ecdsa/p384-iaca.der"),
    signer: include_bytes!("fixtures/ecdsa/p384-signer.der"),
    alternate_iaca: include_bytes!("fixtures/ecdsa/p384-alternate-iaca.der"),
    signer_with_null_parameters: include_bytes!("fixtures/ecdsa/p384-signer-null-parameters.der"),
    signature_oid_der: ECDSA_SHA384_OID_DER,
    curve_oid_der: P384_CURVE_OID_DER,
};
const P521: CurveFixture = CurveFixture {
    iaca: include_bytes!("fixtures/ecdsa/p521-iaca.der"),
    signer: include_bytes!("fixtures/ecdsa/p521-signer.der"),
    alternate_iaca: include_bytes!("fixtures/ecdsa/p521-alternate-iaca.der"),
    signer_with_null_parameters: include_bytes!("fixtures/ecdsa/p521-signer-null-parameters.der"),
    signature_oid_der: ECDSA_SHA512_OID_DER,
    curve_oid_der: P521_CURVE_OID_DER,
};

fn chain(signer: &[u8], iaca: &[u8]) -> X509Chain {
    X509Chain {
        certs: vec![
            parse_cert_der(signer).unwrap(),
            parse_cert_der(iaca).unwrap(),
        ],
    }
}

fn verify(signer: &[u8], iaca: &[u8]) -> Result<(), X509Error> {
    verify_chain_signatures_pure_rust(&chain(signer, iaca))
}

fn replace_last(der: &[u8], original: &[u8], replacement: &[u8]) -> Vec<u8> {
    assert_eq!(original.len(), replacement.len());
    let mut result = der.to_vec();
    let offset = der
        .windows(original.len())
        .rposition(|bytes| bytes == original)
        .unwrap();
    let end = offset.checked_add(original.len()).unwrap();
    result
        .get_mut(offset..end)
        .unwrap()
        .copy_from_slice(replacement);
    result
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn verifies_p256_signer_and_high_s_iaca_signatures() {
    for fixture in [&P384, &P521] {
        let path = chain(fixture.signer, fixture.iaca);
        assert!(matches!(
            &path.leaf().unwrap().profile.public_key,
            PublicKeyProfile::Ec { curve: Some(curve), .. } if curve.as_str() == P256_CURVE_OID
        ));
        assert_eq!(verify_chain_signatures_pure_rust(&path), Ok(()));
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn fixtures_cover_high_s_on_both_link_and_anchor() {
    use openssl::{
        bn::{BigNum, BigNumContext},
        ecdsa::EcdsaSig,
        x509::X509,
    };

    for fixture in [&P384, &P521] {
        let anchor = X509::from_der(fixture.iaca).unwrap();
        let key = anchor.public_key().unwrap().ec_key().unwrap();
        let mut order = BigNum::new().unwrap();
        let mut context = BigNumContext::new().unwrap();
        key.group().order(&mut order, &mut context).unwrap();
        let mut half_order = BigNum::new().unwrap();
        half_order.rshift1(&order).unwrap();

        for der in [fixture.iaca, fixture.signer] {
            let certificate = X509::from_der(der).unwrap();
            let signature = EcdsaSig::from_der(certificate.signature().as_slice()).unwrap();
            assert!(signature.s() > &half_order);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn requires_exact_issuer_spki_algorithm_and_named_curve() {
    let unsupported = Err(X509Error::SignatureFailed(
        X509SignatureFailure::UnsupportedAlgorithm,
    ));
    for (fixture, other_curve) in [(&P384, &P521), (&P521, &P384)] {
        // The signature and actual EC point are unchanged. Rejection must
        // follow from the received identifiers before signature verification.
        let wrong_curve = replace_last(
            fixture.iaca,
            fixture.curve_oid_der,
            other_curve.curve_oid_der,
        );
        let wrong_algorithm = replace_last(
            fixture.iaca,
            EC_PUBLIC_KEY_OID_DER,
            OTHER_PUBLIC_KEY_OID_DER,
        );
        // An OCTET STRING with the same contents is not a named-curve OID.
        let mut wrong_parameter_type = fixture.curve_oid_der.to_vec();
        *wrong_parameter_type.first_mut().unwrap() = 0x04;
        let wrong_parameter =
            replace_last(fixture.iaca, fixture.curve_oid_der, &wrong_parameter_type);
        for iaca in [wrong_curve, wrong_algorithm, wrong_parameter] {
            assert_eq!(verify(fixture.signer, &iaca), unsupported);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rejects_a_different_key_on_the_correct_curve() {
    for fixture in [&P384, &P521] {
        assert_eq!(
            (verify(fixture.signer, fixture.alternate_iaca))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(X509Error::SignatureFailed(
                X509SignatureFailure::InvalidSignature
            )))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn requires_matching_and_parameterless_ecdsa_signature_identifiers() {
    for (fixture, other_curve) in [(&P384, &P521), (&P521, &P384)] {
        assert_eq!(
            (verify(fixture.signer_with_null_parameters, fixture.iaca))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(X509Error::SignatureFailed(
                X509SignatureFailure::UnsupportedAlgorithm
            )))
        );
        let mismatched = replace_last(
            fixture.signer,
            fixture.signature_oid_der,
            other_curve.signature_oid_der,
        );
        assert_eq!(
            (verify(&mismatched, fixture.iaca))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(X509Error::SignatureFailed(
                X509SignatureFailure::AlgorithmIdentifierMismatch
            )))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rejects_altered_link_and_anchor_signatures() {
    let invalid: Result<(), IdentityReason> = Err(IdentityReason::from(
        X509Error::SignatureFailed(X509SignatureFailure::InvalidSignature),
    ));
    for fixture in [&P384, &P521] {
        let mut altered_signer = fixture.signer.to_vec();
        let mut altered_iaca = fixture.iaca.to_vec();
        *altered_signer.last_mut().unwrap() ^= 1;
        *altered_iaca.last_mut().unwrap() ^= 1;
        assert_eq!(
            (verify(&altered_signer, fixture.iaca)).map_err(IdentityReason::from),
            invalid
        );
        assert_eq!(
            (verify(fixture.signer, &altered_iaca)).map_err(IdentityReason::from),
            invalid
        );
    }
}
