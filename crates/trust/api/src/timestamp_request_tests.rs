// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use buffa::{EnumValue, Message};
use der::Decode;
use reallyme_crypto::core::{CryptoError, RngOutputKind};
use zeroize::Zeroizing;

use super::{
    build_timestamp_request, BuildTimestampRequest, BuildTimestampResult, ObjectIdentifier,
    SecureRandom, TimeStampReq, TimestampImprintAlgorithm as Algorithm,
    TimestampRequestErrorReason as Reason, NONCE_BYTES, SHA256_OID, SHA384_OID, SHA512_OID,
};

const POLICY: &str = "1.3.6.1.4.1.55555.1";

struct Fill(u8);

impl SecureRandom for Fill {
    fn fill_secure(&mut self, output: &mut [u8], kind: RngOutputKind) -> Result<(), CryptoError> {
        assert_eq!(kind, RngOutputKind::Generic);
        output.fill(self.0);
        Ok(())
    }
}

struct Unavailable;

impl SecureRandom for Unavailable {
    fn fill_secure(&mut self, _: &mut [u8], _: RngOutputKind) -> Result<(), CryptoError> {
        Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}

fn request(algorithm: Algorithm, size: usize) -> BuildTimestampRequest {
    BuildTimestampRequest::default()
        .with_imprint_algorithm(algorithm)
        .with_message_imprint([0x11; 64].get(..size).unwrap().to_vec())
        .with_policy_oid(POLICY.to_owned())
}

#[test]
fn request_round_trips_the_exact_imprint_policy_nonce_and_certificate_flag() {
    for (algorithm, oid, size) in [
        (Algorithm::Sha256, SHA256_OID, 32),
        (Algorithm::Sha384, SHA384_OID, 48),
        (Algorithm::Sha512, SHA512_OID, 64),
    ] {
        let request = request(algorithm, size);
        let encoded = Zeroizing::new(request.encode_to_vec());
        let decoded = BuildTimestampRequest::decode(&mut encoded.as_slice()).unwrap();
        let result = build_timestamp_request(&decoded, &mut Fill(0x80)).unwrap();
        let wire = Zeroizing::new(result.encode_to_vec());
        let response = BuildTimestampResult::decode(&mut wire.as_slice()).unwrap();
        let parsed = TimeStampReq::from_der(response.request_der.as_slice()).unwrap();

        assert_eq!(result, response);
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.message_imprint.hash_algorithm.algorithm, oid);
        assert_eq!(
            parsed.message_imprint.hashed_message.as_bytes(),
            request.message_imprint.as_slice()
        );
        assert_eq!(parsed.req_policy, ObjectIdentifier::new(POLICY).unwrap());
        assert_eq!(parsed.nonce.as_bytes(), [0x80; NONCE_BYTES]);
        assert_eq!(response.nonce.as_slice(), [0x80; NONCE_BYTES]);
        assert!(parsed.cert_req);
    }
}

#[test]
fn request_rejects_invalid_policy_digest_and_missing_randomness() {
    let good = request(Algorithm::Sha256, 32);
    let inputs = [
        (
            good.clone().with_imprint_algorithm(EnumValue::Unknown(99)),
            Reason::UnsupportedImprintAlgorithm,
        ),
        (
            good.clone().with_imprint_algorithm(Algorithm::default()),
            Reason::UnsupportedImprintAlgorithm,
        ),
        (request(Algorithm::Sha384, 32), Reason::InvalidImprint),
        (request(Algorithm::Sha256, 0), Reason::InvalidImprint),
        (
            good.clone().with_policy_oid("".to_owned()),
            Reason::InvalidPolicy,
        ),
        (
            good.clone().with_policy_oid("example".to_owned()),
            Reason::InvalidPolicy,
        ),
        (
            good.clone().with_policy_oid("1.2.".repeat(512)),
            Reason::InvalidPolicy,
        ),
    ];
    for (input, expected) in inputs {
        assert_eq!(
            build_timestamp_request(&input, &mut Fill(0x80))
                .unwrap_err()
                .reason(),
            expected
        );
    }
    assert_eq!(
        build_timestamp_request(&good, &mut Fill(0))
            .unwrap_err()
            .reason(),
        Reason::RandomnessUnavailable,
    );
    assert_eq!(
        build_timestamp_request(&good, &mut Unavailable)
            .unwrap_err()
            .reason(),
        Reason::RandomnessUnavailable,
    );
}
