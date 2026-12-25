// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve certificate admission separately from Codec's guarded PEM syntax.

#![allow(clippy::expect_used)]

use reallyme_codec::base64::base64_to_bytes;
use reallyme_ssi_proto::{
    generated::proto::reallyme::{
        identity::common::v1::{IdentityStackError, IdentityStackErrorDomain},
        identity_core::v1::IdentityCoreErrorReason,
    },
    upstream_failure::{CodecErrorReason, StackErrorSource, UpstreamFailure},
};
use reallyme_trust_x509::{
    parse_cert_der, parse_cert_pem, parse_chain_pem, X509Error, X509ResourceLimit,
    MAX_X509_CERTIFICATE_DER_BYTES, MAX_X509_CHAIN_CERTIFICATES,
};

fn fixture() -> (Vec<u8>, String) {
    let der = base64_to_bytes(include_str!("fixtures/qwac_server_auth_cert.der.b64").trim())
        .expect("certificate fixture");
    let pem = pem::encode(&pem::Pem::new("CERTIFICATE", der.as_slice()));
    (der, pem)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pem_certificate_compatibility_matches_the_previous_parser() {
    let (der, pem) = fixture();
    let inline = pem.replace(['\r', '\n'], "");
    let unicode = pem.replace("\r\n", "\u{2003}\n");
    let headers = pem.replacen("\r\n", "\r\nLegacy-Header: retained\r\n\r\n", 1);
    let incomplete = "-----BEGIN CERTIFICATE-----\nunfinished";
    let cases = [
        pem.clone(),
        format!("prose before {inline} and after"),
        unicode,
        headers,
        format!("{pem}{incomplete}"),
    ];
    for input in cases {
        let previous = pem::parse(input.as_bytes()).expect("legacy admission");
        assert_eq!(previous.contents(), der);
        assert_eq!(
            parse_cert_pem(input.as_bytes()).expect("compatible certificate"),
            parse_cert_der(&der).expect("DER certificate")
        );
        assert_eq!(
            parse_chain_pem(input.as_bytes())
                .expect("compatible chain")
                .len(),
            pem::parse_many(input.as_bytes())
                .expect("legacy chain")
                .len()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_import_round_trips_the_exact_signed_der() {
    let (expected_der, original_pem) = fixture();
    let imported = parse_cert_pem(original_pem.as_bytes()).expect("import PEM certificate");
    assert_eq!(imported.der, expected_der);

    let armor = pem::encode(&pem::Pem::new("CERTIFICATE", imported.der.as_slice()));
    let reimported = parse_cert_pem(armor.as_bytes()).expect("reimport the same certificate");
    assert_eq!(reimported, imported);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pem_selection_and_existing_resource_limits_are_preserved() {
    let (_, pem) = fixture();
    let malformed = "-----BEGIN CERTIFICATE-----\n%%%%\n-----END CERTIFICATE-----\n";
    assert!(parse_cert_pem(format!("{pem}{malformed}").as_bytes()).is_ok());
    let large_ignored = pem::encode(&pem::Pem::new(
        "PRIVATE KEY",
        vec![0; MAX_X509_CERTIFICATE_DER_BYTES + 1],
    ));
    assert_eq!(
        parse_cert_pem(large_ignored.as_bytes()).err(),
        Some(X509Error::UnsupportedPemLabel)
    );
    // Only certificate blocks count toward the chain limit, even when ignored
    // blocks exceed the decoder's default block limit.
    let ignored = pem::encode(&pem::Pem::new("IGNORED", []));
    let bundle = format!("{large_ignored}{}{pem}", ignored.repeat(65));
    assert_eq!(
        parse_chain_pem(bundle.as_bytes())
            .expect("ignored blocks")
            .len(),
        1
    );
    assert_eq!(
        parse_chain_pem(pem.repeat(MAX_X509_CHAIN_CERTIFICATES).as_bytes())
            .expect("exact chain limit")
            .len(),
        MAX_X509_CHAIN_CERTIFICATES
    );
    assert_eq!(
        parse_chain_pem(pem.repeat(MAX_X509_CHAIN_CERTIFICATES + 1).as_bytes()).err(),
        Some(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::CertificateChainTooLong
        ))
    );
    let oversized = pem::encode(&pem::Pem::new(
        "CERTIFICATE",
        vec![0; MAX_X509_CERTIFICATE_DER_BYTES + 1],
    ));
    for error in [
        parse_cert_pem(oversized.as_bytes()).err(),
        parse_chain_pem(oversized.as_bytes()).err(),
    ] {
        assert_eq!(
            error,
            Some(X509Error::ResourceLimitExceeded(
                X509ResourceLimit::CertificateDerTooLarge
            ))
        );
    }
    for input in [
        b"".as_slice(),
        b"prose without armor",
        b"-----BEGIN CERTIFICATE-----",
    ] {
        assert_eq!(parse_cert_pem(input).err(), Some(X509Error::InvalidPem));
        assert_eq!(parse_chain_pem(input).err(), Some(X509Error::InvalidPem));
    }
    let empty = b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----";
    assert_eq!(parse_cert_pem(empty).err(), Some(X509Error::InvalidDer));
    assert_eq!(
        parse_chain_pem(ignored.as_bytes()).err(),
        Some(X509Error::InvalidPem)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pem_failures_retain_codec_reasons_and_x509_context() {
    let cases = [
        (
            b"-----BEGIN CERTIFICATE-----\n%%%%\n-----END CERTIFICATE-----".as_slice(),
            CodecErrorReason::CODEC_ERROR_REASON_PEM_INVALID_BASE64,
        ),
        (
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----",
            CodecErrorReason::CODEC_ERROR_REASON_PEM_LABEL_MISMATCH,
        ),
        (
            b"-----BEGIN CERTIFICATE-----\nno colon\n\nAAAA\n-----END CERTIFICATE-----",
            CodecErrorReason::CODEC_ERROR_REASON_PEM_INVALID_BODY,
        ),
        (
            b"-----BEGIN CERTIFICATE-----\n\xff\n-----END CERTIFICATE-----",
            CodecErrorReason::CODEC_ERROR_REASON_PEM_INVALID_BODY,
        ),
        (
            b"-----BEGIN -----\nAAAA\n-----END -----",
            CodecErrorReason::CODEC_ERROR_REASON_PEM_INVALID_BOUNDARY,
        ),
    ];
    for (input, expected) in cases {
        assert!(pem::parse(input).is_err());
        for error in [
            parse_cert_pem(input).expect_err("invalid certificate PEM"),
            parse_chain_pem(input).expect_err("invalid chain PEM"),
        ] {
            assert_eq!(
                IdentityCoreErrorReason::from(error),
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_INVALID_PEM
            );
            let failure = error.upstream_failure().expect("Codec provenance");
            let stack: IdentityStackError = failure.into();
            assert_eq!(
                stack.domain,
                IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_CODEC
            );
            let expected_stack: IdentityStackError = UpstreamFailure::codec(
                expected,
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_INVALID_PEM,
            )
            .into();
            assert_eq!(stack.reason_code, expected_stack.reason_code);
            assert!(stack.correlation_id.is_empty());
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bundle_block_budget_includes_ignored_labels() {
    let (_, certificate) = fixture();
    let ignored = pem::encode(&pem::Pem::new("IGNORED", []));
    let mut bundle = ignored.repeat(4_095);
    bundle.push_str(&certificate);
    assert_eq!(
        parse_chain_pem(bundle.as_bytes())
            .expect("at block limit")
            .len(),
        1
    );
    bundle.push_str(&ignored);
    let error = parse_chain_pem(bundle.as_bytes()).expect_err("over block limit");
    assert_eq!(
        error.upstream_failure(),
        Some(UpstreamFailure::codec(
            CodecErrorReason::CODEC_ERROR_REASON_PEM_RESOURCE_LIMIT_EXCEEDED,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_INVALID_PEM,
        ))
    );
}
