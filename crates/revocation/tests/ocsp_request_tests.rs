// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OCSP request framing, input bounds, and issuer-binding tests.

#![allow(clippy::unwrap_used)]

use reallyme_revocation::ocsp::{
    encode_ocsp_request_der, OcspRequestErrorReason as Reason, OCSP_REQUEST_NONCE_BYTES,
};
use reallyme_ssi_proto::generated::proto::identity::trust::revocation::v1::{
    EncodeOcspRequest, OcspCertIdHash,
};

const LEAF: &[u8] = include_bytes!("ocsp-fixtures/leaf.der");
const ISSUER: &[u8] = include_bytes!("ocsp-fixtures/issuer.der");
const BASE_CERTIFICATE_BUDGET: usize = 65_536;

fn request() -> EncodeOcspRequest {
    EncodeOcspRequest::default()
        .with_certificate_der(LEAF.to_vec())
        .with_issuer_der(ISSUER.to_vec())
        .with_cert_id_hash(OcspCertIdHash::Sha256)
}

#[test]
fn rejects_invalid_bounds_and_nonce_before_dispatching() {
    for invalid in [Vec::new(), vec![0; BASE_CERTIFICATE_BUDGET + 1]] {
        for input in [
            request().with_certificate_der(invalid.clone()),
            request().with_issuer_der(invalid),
        ] {
            assert_eq!(
                encode_ocsp_request_der(&input).unwrap_err().reason(),
                Reason::InvalidCertificate
            );
        }
    }
    for nonce in [
        Vec::new(),
        vec![1; OCSP_REQUEST_NONCE_BYTES - 1],
        vec![1; OCSP_REQUEST_NONCE_BYTES + 1],
        vec![0; OCSP_REQUEST_NONCE_BYTES],
    ] {
        let input = request().with_nonce(nonce);
        assert_eq!(
            encode_ocsp_request_der(&input).unwrap_err().reason(),
            Reason::InvalidNonce
        );
    }
    let invalid_hash = request().with_cert_id_hash(OcspCertIdHash::Unspecified);
    assert_eq!(
        encode_ocsp_request_der(&invalid_hash).unwrap_err().reason(),
        Reason::UnsupportedCertIdHash
    );
}

#[test]
fn maps_request_failures_to_stable_protobuf_reasons() {
    use reallyme_revocation::ocsp::OcspRequestError;
    use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as Proto;

    for (reason, expected) in [
        (
            Reason::InvalidCertificate,
            Proto::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT,
        ),
        (
            Reason::IssuerMismatch,
            Proto::IDENTITY_CORE_ERROR_REASON_TRUST_STATUS_FAILURE,
        ),
        (
            Reason::UnsupportedCertIdHash,
            Proto::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM,
        ),
        (
            Reason::InvalidNonce,
            Proto::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT,
        ),
        (
            Reason::Encoding,
            Proto::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED,
        ),
        (
            Reason::Unsupported,
            Proto::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM,
        ),
    ] {
        assert_eq!(Proto::from(OcspRequestError::from(reason)), expected);
    }
}

#[cfg(not(all(feature = "ocsp-openssl", not(target_arch = "wasm32"))))]
#[test]
fn reports_the_unavailable_backend_explicitly() {
    assert_eq!(
        encode_ocsp_request_der(&request()).unwrap_err().reason(),
        Reason::Unsupported
    );
}

#[cfg(all(feature = "ocsp-openssl", not(target_arch = "wasm32")))]
mod native {
    use buffa::Message;
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        ocsp::{OcspCertId, OcspRequest},
        pkey::PKey,
        x509::{X509NameBuilder, X509},
    };
    use reallyme_ssi_proto::generated::proto::identity::trust::revocation::v1::EncodedOcspRequest;
    use zeroize::Zeroizing;

    use super::{
        encode_ocsp_request_der, request, EncodeOcspRequest, OcspCertIdHash, Reason, ISSUER, LEAF,
        OCSP_REQUEST_NONCE_BYTES,
    };

    #[test]
    fn matches_openssl_certificate_identifiers_for_both_digest_profiles() {
        let leaf = X509::from_der(LEAF).unwrap();
        let issuer = X509::from_der(ISSUER).unwrap();
        for (algorithm, digest) in [
            (OcspCertIdHash::Sha256, MessageDigest::sha256()),
            (OcspCertIdHash::Sha1, MessageDigest::sha1()),
        ] {
            let input = request().with_cert_id_hash(algorithm);
            let mut reference = OcspRequest::new().unwrap();
            reference
                .add_id(OcspCertId::from_cert(digest, &leaf, &issuer).unwrap())
                .unwrap();
            let encoded = encode_ocsp_request_der(&input).unwrap();
            assert_eq!(encoded.request_der.as_slice(), reference.to_der().unwrap());
        }
    }

    #[test]
    fn encodes_one_noncritical_rfc_9654_nonce_after_generated_round_trip() {
        let nonce = [0xa5; OCSP_REQUEST_NONCE_BYTES];
        let input = request().with_nonce(nonce.to_vec());
        let input_wire = Zeroizing::new(input.encode_to_vec());
        let decoded = EncodeOcspRequest::decode(&mut input_wire.as_slice()).unwrap();
        let encoded = encode_ocsp_request_der(&decoded).unwrap();
        let encoded_wire = Zeroizing::new(encoded.encode_to_vec());
        let decoded_result = EncodedOcspRequest::decode(&mut encoded_wire.as_slice()).unwrap();
        let der = decoded_result.request_der.as_slice();
        assert_eq!(OcspRequest::from_der(der).unwrap().to_der().unwrap(), der);

        // [2] EXPLICIT Extensions containing the OCSP nonce OID and two OCTET
        // STRING headers. The inner header is the DER encoding of Nonce.
        let mut expected_extension = vec![
            0xa2, 0x33, 0x30, 0x31, 0x30, 0x2f, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
            0x30, 0x01, 0x02, 0x04, 0x22, 0x04, 0x20,
        ];
        expected_extension.extend_from_slice(&nonce);
        assert!(der.ends_with(&expected_extension));
    }

    #[test]
    fn rejects_malformed_certificates_and_issuers_with_the_wrong_name_or_key() {
        let mut trailing_der = LEAF.to_vec();
        trailing_der.push(0);
        for input in [
            request().with_certificate_der(trailing_der),
            request().with_issuer_der(vec![0x30, 0x00]),
        ] {
            assert_eq!(
                encode_ocsp_request_der(&input).unwrap_err().reason(),
                Reason::InvalidCertificate
            );
        }
        let unrelated_issuer =
            request().with_issuer_der(include_bytes!("ocsp-fixtures/root.der").to_vec());
        assert_eq!(
            encode_ocsp_request_der(&unrelated_issuer)
                .unwrap_err()
                .reason(),
            Reason::IssuerMismatch
        );

        let wrong_key_input = request().with_certificate_der(leaf_signed_by_a_different_key());
        assert_eq!(
            encode_ocsp_request_der(&wrong_key_input)
                .unwrap_err()
                .reason(),
            Reason::IssuerMismatch
        );
    }

    fn leaf_signed_by_a_different_key() -> Vec<u8> {
        let expected_issuer = X509::from_der(ISSUER).unwrap();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let other_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject
            .append_entry_by_text("CN", "wrong-key test leaf")
            .unwrap();
        let serial = Asn1Integer::from_bn(&openssl::bn::BigNum::from_u32(17).unwrap()).unwrap();
        let from = Asn1Time::from_unix(1_700_000_000).unwrap();
        let until = Asn1Time::from_unix(1_800_000_000).unwrap();
        let mut leaf = X509::builder().unwrap();
        leaf.set_version(2).unwrap();
        leaf.set_serial_number(&serial).unwrap();
        leaf.set_subject_name(&subject.build()).unwrap();
        leaf.set_issuer_name(expected_issuer.subject_name())
            .unwrap();
        leaf.set_not_before(&from).unwrap();
        leaf.set_not_after(&until).unwrap();
        leaf.set_pubkey(&other_key).unwrap();
        leaf.sign(&other_key, MessageDigest::sha256()).unwrap();
        leaf.build().to_der().unwrap()
    }
}
