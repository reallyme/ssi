// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated-boundary tests for exact X.509 certificate export.

#![allow(clippy::unwrap_used)]

use reallyme_codec_proto::{decode_protobuf, encode_protobuf};
use reallyme_ssi_proto::generated::proto::identity::trust::x509::v1::{
    CertificateExportRequest, CertificateExportResult,
};
use reallyme_trust_x509::{
    export_certificate, X509Error, X509ResourceLimit, MAX_X509_CERTIFICATE_DER_BYTES,
};

const CERTIFICATE: &[u8] = include_bytes!("fixtures/ecdsa/matrix/p256-sha256-signer-low.der");

#[test]
fn exports_the_exact_signed_certificate() {
    let input = CertificateExportRequest::default().with_certificate_der(CERTIFICATE.to_vec());
    let output = export_certificate(&input).unwrap();
    assert_eq!(output.certificate_der.as_slice(), CERTIFICATE);
}

#[test]
fn export_preserves_signed_bytes_through_a_protobuf_round_trip() {
    let input = CertificateExportRequest::default().with_certificate_der(CERTIFICATE.to_vec());
    let encoded_request = encode_protobuf(&input).unwrap();
    let decoded_request = decode_protobuf(&encoded_request).unwrap();
    let output = export_certificate(&decoded_request).unwrap();
    let encoded_output = encode_protobuf(&output).unwrap();
    let decoded_output: CertificateExportResult = decode_protobuf(&encoded_output).unwrap();
    assert_eq!(decoded_output.certificate_der.as_slice(), CERTIFICATE);
}

#[test]
fn export_rejects_partial_trailing_and_oversized_certificate_inputs() {
    let mut trailing = CERTIFICATE.to_vec();
    trailing.push(0);
    let mut truncated = CERTIFICATE.to_vec();
    truncated.pop();
    for malformed in [Vec::new(), truncated, trailing] {
        let request = CertificateExportRequest::default().with_certificate_der(malformed);
        assert!(matches!(
            export_certificate(&request),
            Err(X509Error::InvalidDer)
        ));
    }
    let over_budget = MAX_X509_CERTIFICATE_DER_BYTES.checked_add(1).unwrap();
    let request = CertificateExportRequest::default().with_certificate_der(vec![0; over_budget]);
    assert!(matches!(
        export_certificate(&request),
        Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateDerTooLarge
        ))
    ));
}
