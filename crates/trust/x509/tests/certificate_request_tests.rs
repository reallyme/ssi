// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! PKCS #10 generation and proof-of-possession integration tests.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used)]

use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, EcPoint},
    nid::Nid,
    pkey::PKey,
    x509::{extension::SubjectAlternativeName, X509Builder, X509NameBuilder, X509Req},
};
use reallyme_codec_proto::{decode_protobuf, encode_protobuf};
use reallyme_crypto::{
    core::Algorithm, p256::generate_p256_keypair_from_secret_key, signer::DispatchSigner,
};
use reallyme_ssi_proto::generated::proto::identity::trust::x509::v1::{
    CertificateSigningRequestResult, CreateCertificateSigningRequest,
    RequestedCertificateExtension, RequestedCertificateValidity,
};
use reallyme_trust_x509::certificate_request::{
    create_certificate_signing_request, CertificateRequestErrorReason,
};
use x509_parser::{extensions::X509Extension, prelude::FromDer};
use zeroize::Zeroizing;

const SUBJECT: &str = "Certificate Request Interoperability";
const SAN_OID: &str = "2.5.29.17";

fn request_fixture() -> (CreateCertificateSigningRequest, DispatchSigner, Vec<u8>) {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, SUBJECT).unwrap();
    let name = name.build();
    let name_der = name.to_der().unwrap();
    let (point, secret) = generate_p256_keypair_from_secret_key(&Zeroizing::new([8; 32])).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let mut context = BigNumContext::new().unwrap();
    let openssl_point = EcPoint::from_bytes(&group, &point, &mut context).unwrap();
    let public =
        PKey::from_ec_key(EcKey::from_public_key(&group, &openssl_point).unwrap()).unwrap();
    let spki = public.public_key_to_der().unwrap();

    let builder = X509Builder::new().unwrap();
    let san = SubjectAlternativeName::new()
        .dns("certificate-request.example")
        .uri("https://certificate-request.example/subject")
        .build(&builder.x509v3_context(None, None))
        .unwrap()
        .to_der()
        .unwrap();
    let (remaining, extension) = X509Extension::from_der(&san).unwrap();
    assert!(remaining.is_empty());
    let request = CreateCertificateSigningRequest::default()
        .with_subject_name_der(name_der)
        .with_subject_public_key_info_der(spki)
        .with_extensions(vec![RequestedCertificateExtension::default()
            .with_oid(SAN_OID.to_owned())
            .with_value_der(extension.value.to_vec())])
        .with_requested_validity(
            RequestedCertificateValidity::default()
                .with_not_before_unix_seconds(1_800_000_000)
                .with_not_after_unix_seconds(1_800_086_400),
        );
    (
        request,
        DispatchSigner::new(Algorithm::P256, secret).unwrap(),
        san,
    )
}

#[test]
fn creates_a_pkcs10_request_with_an_openssl_verified_subject_proof() {
    let (request, signer, san) = request_fixture();
    let transport = encode_protobuf(&request).unwrap();
    let decoded = decode_protobuf(&transport).unwrap();
    let result = create_certificate_signing_request(&decoded, &signer).unwrap();
    let wire = encode_protobuf(&result).unwrap();
    let decoded_result: CertificateSigningRequestResult = decode_protobuf(&wire).unwrap();
    assert_eq!(decoded_result, result);
    assert_eq!(
        decoded_result.requested_validity,
        request.requested_validity
    );

    let csr = X509Req::from_der(decoded_result.request_der.as_slice()).unwrap();
    assert_eq!(csr.to_der().unwrap(), decoded_result.request_der.as_slice());
    let public = csr.public_key().unwrap();
    assert_eq!(
        public.public_key_to_der().unwrap(),
        request.subject_public_key_info_der.as_slice()
    );
    assert_eq!(
        csr.subject_name().to_der().unwrap(),
        request.subject_name_der.as_slice()
    );
    assert!(csr.verify(&public).unwrap());
    let mut extensions = csr.extensions().unwrap().into_iter();
    assert_eq!(extensions.next().unwrap().to_der().unwrap(), san);
    assert!(extensions.next().is_none());
}

#[test]
fn rejects_wrong_signer_invalid_validity_and_duplicate_extensions() {
    let (mut request, signer, _) = request_fixture();
    let (_, wrong_secret) =
        generate_p256_keypair_from_secret_key(&Zeroizing::new([9; 32])).unwrap();
    let wrong = DispatchSigner::new(Algorithm::P256, wrong_secret).unwrap();
    assert_eq!(
        create_certificate_signing_request(&request, &wrong)
            .unwrap_err()
            .reason(),
        CertificateRequestErrorReason::InvalidProofOfPossession,
    );

    let extension = request.extensions.first().unwrap().clone();
    request.extensions.push(extension.clone());
    assert_eq!(
        create_certificate_signing_request(&request, &signer)
            .unwrap_err()
            .reason(),
        CertificateRequestErrorReason::InvalidExtension,
    );
    request = request.with_extensions(vec![extension]);
    request.requested_validity = Some(
        RequestedCertificateValidity::default()
            .with_not_before_unix_seconds(20)
            .with_not_after_unix_seconds(10),
    )
    .into();
    assert_eq!(
        create_certificate_signing_request(&request, &signer)
            .unwrap_err()
            .reason(),
        CertificateRequestErrorReason::InvalidValidity,
    );
    request.requested_validity = None.into();
    request.subject_name_der = vec![0x05, 0x00].into();
    assert_eq!(
        create_certificate_signing_request(&request, &signer)
            .unwrap_err()
            .reason(),
        CertificateRequestErrorReason::InvalidSubject,
    );
}

#[test]
fn creates_canonical_requests_for_both_mldsa_certificate_algorithms() {
    use const_oid::db::fips204::{ID_ML_DSA_65, ID_ML_DSA_87};
    use der::{
        asn1::{BitStringRef, ObjectIdentifier},
        Encode, Sequence,
    };
    use reallyme_crypto::{dispatch, operations::signature::generate_key_pair};
    use x509_parser::certification_request::X509CertificationRequest;

    #[derive(Sequence)]
    struct AlgorithmIdentifier {
        oid: ObjectIdentifier,
    }

    #[derive(Sequence)]
    struct PublicKeyInfo<'a> {
        algorithm: AlgorithmIdentifier,
        key: BitStringRef<'a>,
    }

    let (request, _, _) = request_fixture();
    for (algorithm, oid) in [
        (Algorithm::MlDsa65, ID_ML_DSA_65),
        (Algorithm::MlDsa87, ID_ML_DSA_87),
    ] {
        let mut keypair = generate_key_pair(algorithm).unwrap();
        let spki = PublicKeyInfo {
            algorithm: AlgorithmIdentifier { oid },
            key: BitStringRef::from_bytes(&keypair.public_key).unwrap(),
        }
        .to_der()
        .unwrap();
        let input = request.clone().with_subject_public_key_info_der(spki);
        let signer =
            DispatchSigner::new(algorithm, core::mem::take(&mut keypair.secret_key)).unwrap();
        let result = create_certificate_signing_request(&input, &signer).unwrap();
        let (remaining, csr) =
            X509CertificationRequest::from_der(result.request_der.as_slice()).unwrap();
        assert!(remaining.is_empty());
        assert_eq!(
            csr.signature_algorithm.algorithm.to_id_string(),
            oid.to_string()
        );
        assert!(csr.signature_algorithm.parameters.is_none());
        assert_eq!(
            csr.certification_request_info
                .subject_pki
                .subject_public_key
                .data
                .as_ref(),
            keypair.public_key.as_slice()
        );
        dispatch::verify(
            algorithm,
            &keypair.public_key,
            csr.certification_request_info.raw,
            csr.signature_value.data.as_ref(),
        )
        .unwrap();
    }
}

#[test]
fn rejects_invalid_or_overbudget_certificate_requests_before_signing() {
    use std::cell::Cell;

    use der::{asn1::OctetStringRef, Encode};
    use reallyme_crypto::{core::CryptoError, signer::Signer};

    struct CountingSigner(Cell<u32>);

    impl Signer for CountingSigner {
        fn alg(&self) -> Algorithm {
            Algorithm::P256
        }

        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, CryptoError> {
            self.0.set(self.0.get().saturating_add(1));
            Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
        }
    }

    let (request, _, _) = request_fixture();
    let signer = CountingSigner(Cell::new(0));
    let large = [0; 16_300];
    let value = OctetStringRef::new(&large).unwrap().to_der().unwrap();
    let oversized = request
        .clone()
        .with_extensions(vec![RequestedCertificateExtension::default()
            .with_oid("1.3.6.1.4.1.55555.1".to_owned())
            .with_value_der(value)]);
    assert_eq!(
        create_certificate_signing_request(&oversized, &signer)
            .unwrap_err()
            .reason(),
        CertificateRequestErrorReason::ResourceLimit,
    );
    let invalid_alt_names = request.with_extensions(vec![RequestedCertificateExtension::default()
        .with_oid(SAN_OID.to_owned())
        .with_value_der(vec![0x30, 0x00])]);
    assert_eq!(
        create_certificate_signing_request(&invalid_alt_names, &signer)
            .unwrap_err()
            .reason(),
        CertificateRequestErrorReason::InvalidExtension,
    );
    assert_eq!(signer.0.get(), 0);
}
