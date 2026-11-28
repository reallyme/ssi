// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "mdoc-crypto")]
#![allow(missing_docs, clippy::unwrap_used)]

use ciborium::value::Value;
use reallyme_cose::containers::{signature_to_cose, SignatureEncoding};
use reallyme_cose::iso18013::Iso18013SignatureCurve;
use reallyme_cose::sign1::build_sign1_signature_structure;
use reallyme_cose::{cose_sign1_with_signature_algorithm, Algorithm, CoseSignatureAlgorithm};
use reallyme_mdoc::{validate_issuer_auth, MdocEnvelopeError};
use reallyme_ssi_proto::upstream_failure::{StackErrorSource, UpstreamFailure};
use std::cell::Cell;
use zeroize::Zeroizing;

const PAYLOAD: &[u8] = b"synthetic issuer payload";
const KID: &[u8] = b"issuer-fixture";
const MAX_FIXTURE_STRUCTURE_BYTES: usize = 1024;

fn encode(value: Value) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    ciborium::ser::into_writer(&value, &mut *bytes).unwrap();
    bytes
}

#[test]
fn primitive_resolver_keeps_public_arguments_for_resolved_registrations() {
    for (primitive, registration) in [
        (Algorithm::Ed25519, CoseSignatureAlgorithm::Ed25519),
        (Algorithm::P256, CoseSignatureAlgorithm::Es256),
        (Algorithm::P384, CoseSignatureAlgorithm::Esp384),
        (Algorithm::P521, CoseSignatureAlgorithm::Esp512),
    ] {
        let (public, private) = reallyme_crypto::dispatch::generate_keypair(primitive).unwrap();
        let token = cose_sign1_with_signature_algorithm(registration, PAYLOAD, &private, Some(KID))
            .unwrap();
        let calls = Cell::new(0_usize);
        let verified = validate_issuer_auth(&token, |algorithm, kid| {
            calls.set(calls.get().checked_add(1).unwrap());
            assert_eq!(algorithm, primitive);
            assert_eq!(kid, KID);
            Some(public.clone())
        })
        .unwrap();
        assert_eq!(verified.as_slice(), PAYLOAD);
        assert_eq!(calls.get(), 1);
    }
}

#[test]
fn valid_legacy_signatures_cannot_select_a_curve_through_a_primitive_resolver() {
    for (primitive, registration, curve) in [
        (
            Algorithm::P384,
            CoseSignatureAlgorithm::Es384,
            Iso18013SignatureCurve::P384,
        ),
        (
            Algorithm::P521,
            CoseSignatureAlgorithm::Es512,
            Iso18013SignatureCurve::P521,
        ),
    ] {
        let (public, private) = reallyme_crypto::dispatch::generate_keypair(primitive).unwrap();
        let protected = encode(Value::Map(vec![
            (
                Value::Integer(1.into()),
                Value::Integer(registration.identifier().into()),
            ),
            (Value::Integer(4.into()), Value::Bytes(KID.to_vec())),
        ]));
        let structure =
            build_sign1_signature_structure(&protected, &[], PAYLOAD, MAX_FIXTURE_STRUCTURE_BYTES)
                .unwrap();
        let der = Zeroizing::new(
            reallyme_crypto::dispatch::sign(primitive, &private, &structure).unwrap(),
        );
        reallyme_crypto::dispatch::verify(primitive, &public, &structure, &der).unwrap();
        let signature = signature_to_cose(curve, SignatureEncoding::EcdsaDer, &der).unwrap();
        // Only the test envelope is assembled here. Both authentication framing
        // and DER-to-COSE conversion use the shared implementation.
        let token = encode(Value::Array(vec![
            Value::Bytes(protected.to_vec()),
            Value::Map(Vec::new()),
            Value::Bytes(PAYLOAD.to_vec()),
            Value::Bytes(signature.to_vec()),
        ]));
        let calls = Cell::new(0_usize);
        let failure = validate_issuer_auth(&token, |_, _| {
            calls.set(calls.get().checked_add(1).unwrap());
            Some(public.clone())
        })
        .unwrap_err();
        assert_eq!(
            failure.upstream_failure(),
            Some(UpstreamFailure::cose(
                reallyme_cose::CoseError::UnsupportedAlgorithm.reason(),
                MdocEnvelopeError::InvalidSignature.into(),
            ))
        );
        assert_eq!(calls.get(), 0);
    }
}
