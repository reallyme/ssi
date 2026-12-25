// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "mdoc-crypto")]
#![allow(clippy::unwrap_used)]
//! RFC 9964 Sign1 coverage through the public COSE APIs used by mdoc.

use ciborium::value::Value;
use reallyme_cose::limits::{
    MAX_COSE_SIGN1_BYTES, MAX_COSE_X5CHAIN_CERTIFICATES, MAX_COSE_X5CHAIN_CERTIFICATE_BYTES,
    MAX_COSE_X5CHAIN_TOTAL_BYTES,
};
use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_from_slice, cose_key_signature_algorithm,
    cose_key_to_public_bytes, cose_key_to_vec,
    cose_sign1_detached_with_signature_algorithm_and_external_aad,
    cose_sign1_with_signature_algorithm_and_external_aad,
    cose_verify1_detached_with_exact_algorithm, cose_verify1_with_x5chain_and_exact_algorithm,
    CoseError, CosePolicy, CoseSign1EncodeOptions, CoseSignatureAlgorithm, X5ChainHeaderPlacement,
};
use reallyme_crypto::dispatch;

const PAYLOAD: &[u8] = b"synthetic mdoc authentication input";
const AAD: &[u8] = b"external context";
const SEED: [u8; 32] = [0x61; 32];
const X5CHAIN: u8 = 33;

// RFC 9964 §5 uses raw public keys and signatures. The negative CBOR
// algorithm labels below are independent of the generated Rust mappings.
const SUITES: [Suite; 3] = [
    Suite {
        suite: CoseSignatureAlgorithm::MlDsa44,
        id: -48,
        key_len: 1_312,
        signature_len: 2_420,
        issuer_seed: [44; 32],
        leaf: include_bytes!("fixtures/issuer_suites/ml-dsa-44.der"),
    },
    Suite {
        suite: CoseSignatureAlgorithm::MlDsa65,
        id: -49,
        key_len: 1_952,
        signature_len: 3_309,
        issuer_seed: [65; 32],
        leaf: include_bytes!("fixtures/issuer_suites/ml-dsa-65.der"),
    },
    Suite {
        suite: CoseSignatureAlgorithm::MlDsa87,
        id: -50,
        key_len: 2_592,
        signature_len: 4_627,
        issuer_seed: [0x1b; 32],
        leaf: include_bytes!("fixtures/issuer_suites/ml-dsa-87.der"),
    },
];

struct Suite {
    suite: CoseSignatureAlgorithm,
    id: i64,
    key_len: usize,
    signature_len: usize,
    issuer_seed: [u8; 32],
    leaf: &'static [u8],
}

fn encode(value: &Value) -> Vec<u8> {
    let mut encoded = Vec::new();
    ciborium::into_writer(value, &mut encoded).unwrap();
    encoded
}

fn decode(encoded: &[u8]) -> Value {
    ciborium::from_reader(encoded).unwrap()
}

fn sign1(encoded: &[u8], id: i64, payload: Value, signature_len: usize) -> [Value; 4] {
    let fields: [Value; 4] = decode(encoded).into_array().unwrap().try_into().unwrap();
    let protected = fields[0].as_bytes().unwrap();
    assert_eq!(*protected, protected_bytes(id));
    assert_eq!(fields[2], payload);
    assert_eq!(fields[3].as_bytes().unwrap().len(), signature_len);
    fields
}

fn protected_bytes(id: i64) -> [u8; 4] {
    [
        0xa1,
        1,
        0x38,
        u8::try_from((-1_i64).checked_sub(id).unwrap()).unwrap(),
    ]
}

fn encode_x5chain(value: Value) -> Value {
    Value::Map(vec![(Value::Integer(X5CHAIN.into()), value)])
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn attached_sign1_verifies_with_an_externally_resolved_leaf() {
    for Suite {
        suite,
        id,
        signature_len,
        issuer_seed,
        leaf,
        ..
    } in SUITES
    {
        let primitive = suite.crypto_algorithm().unwrap();
        // Use the real public key from the fixture. COSE receives the exact
        // chain and leaves the caller in charge of authorizing the leaf.
        let chain = [leaf.to_vec()];
        let public = envelopes_x509::certificate_subject_public_key_info(leaf)
            .unwrap()
            .public_key;
        let policy = CosePolicy::new().allow_cose_algorithm(suite).unwrap();
        let md_policy = policy.clone().with_allow_unprotected_x5chain(true);
        let encode_options = CoseSign1EncodeOptions::new()
            .with_x5chain_der(chain.to_vec())
            .with_x5chain_header_placement(X5ChainHeaderPlacement::Unprotected);
        let attached = cose_sign1_with_signature_algorithm_and_external_aad(
            suite,
            PAYLOAD,
            &issuer_seed,
            None,
            &[],
            encode_options,
        )
        .unwrap();
        let fields = sign1(&attached, id, Value::Bytes(PAYLOAD.to_vec()), signature_len);
        assert_eq!(fields[1], encode_x5chain(Value::Bytes(leaf.to_vec())));
        assert_raw_signature(primitive, &public, &fields, &[]);
        let resolve = |found, supplied: &[Vec<u8>]| {
            assert_eq!(found, suite);
            assert_eq!(supplied, chain.as_slice());
            Some(public.to_vec())
        };
        let verified =
            cose_verify1_with_x5chain_and_exact_algorithm(&attached, &md_policy, resolve).unwrap();
        assert_eq!(verified.cose_algorithm, suite);
        assert_eq!(*verified.payload, PAYLOAD);
        assert_eq!(*verified.x5chain_der, chain);
        assert_eq!(
            verified.x5chain_header_placement,
            X5ChainHeaderPlacement::Unprotected
        );
        assert_eq!(
            cose_verify1_with_x5chain_and_exact_algorithm(&attached, &policy, |_, _| None).err(),
            Some(CoseError::UnprotectedHeaderNotAllowed),
        );
        assert_eq!(
            cose_verify1_with_x5chain_and_exact_algorithm(&attached, &md_policy, |_, _| None).err(),
            Some(CoseError::KeyNotResolved),
        );
        let (wrong_public, _) = dispatch::derive_keypair(primitive, &SEED).unwrap();
        assert_eq!(
            cose_verify1_with_x5chain_and_exact_algorithm(&attached, &md_policy, |_, _| Some(
                wrong_public
            ))
            .err(),
            Some(CoseError::InvalidSignature),
        );
        let mut changed = fields;
        changed[2] = Value::Bytes(b"changed MSO".to_vec());
        assert_eq!(
            cose_verify1_with_x5chain_and_exact_algorithm(
                &encode(&Value::Array(changed.into())),
                &md_policy,
                resolve
            )
            .err(),
            Some(CoseError::InvalidSignature),
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn detached_sign1_binds_the_public_akp_protected_algorithm_payload_and_aad() {
    for Suite {
        suite,
        id,
        key_len,
        signature_len,
        ..
    } in SUITES
    {
        let primitive = suite.crypto_algorithm().unwrap();
        let (public, private) = dispatch::derive_keypair(primitive, &SEED).unwrap();
        assert_eq!(public.len(), key_len);
        let key = cose_key_from_signature_public_bytes(suite, &public).unwrap();
        let key_bytes = cose_key_to_vec(&key).unwrap();
        let [length_hi, length_lo] = u16::try_from(key_len).unwrap().to_be_bytes();
        let mut expected_key = vec![
            0xa3,
            1,
            7,
            3,
            0x38,
            protected_bytes(id)[3],
            0x20,
            0x59,
            length_hi,
            length_lo,
        ];
        expected_key.extend_from_slice(&public);
        assert_eq!(*key_bytes, expected_key);
        let key = cose_key_from_slice(&key_bytes).unwrap();
        let registration = cose_key_signature_algorithm(&key).unwrap().unwrap();
        assert_eq!(registration, suite);
        let key_material = cose_key_to_public_bytes(&key).unwrap();
        assert_eq!(key_material, public);

        let detached = cose_sign1_detached_with_signature_algorithm_and_external_aad(
            suite,
            PAYLOAD,
            &private,
            None,
            AAD,
            CoseSign1EncodeOptions::new(),
        )
        .unwrap();
        let fields = sign1(&detached, id, Value::Null, signature_len);
        assert_raw_signature(primitive, &public, &fields, AAD);
        let verify = |encoded: &[u8], payload: &[u8], aad: &[u8]| {
            cose_verify1_detached_with_exact_algorithm(
                encoded,
                payload,
                aad,
                &CosePolicy::default(),
                |algorithm, kid| {
                    assert!(kid.is_empty());
                    (algorithm == registration).then(|| key_material.clone())
                },
            )
        };
        assert_eq!(
            verify(&detached, PAYLOAD, AAD).unwrap().cose_algorithm,
            suite
        );
        assert_eq!(
            verify(&detached, b"wrong payload", AAD).err(),
            Some(CoseError::InvalidSignature)
        );
        assert_eq!(
            verify(&detached, PAYLOAD, b"wrong aad").err(),
            Some(CoseError::InvalidSignature)
        );
        assert_eq!(
            verify(&detached, PAYLOAD, &[]).err(),
            Some(CoseError::InvalidSignature)
        );

        let mut changed = fields.clone();
        let other_id = if id == -48 { -49 } else { -48 };
        changed[0] = Value::Bytes(protected_bytes(other_id).to_vec());
        assert_eq!(
            verify(&encode(&Value::Array(changed.into())), PAYLOAD, AAD).err(),
            Some(CoseError::KeyNotResolved)
        );
        let mut changed = fields.clone();
        changed[1] = decode(changed[0].as_bytes().unwrap());
        changed[0] = Value::Bytes(Vec::new());
        assert_eq!(
            verify(&encode(&Value::Array(changed.into())), PAYLOAD, AAD).err(),
            Some(CoseError::UnprotectedHeaderNotAllowed)
        );

        let mut changed = fields.clone();
        changed[2] = Value::Bytes(PAYLOAD.to_vec());
        assert_eq!(
            verify(&encode(&Value::Array(changed.into())), PAYLOAD, AAD).err(),
            Some(CoseError::InvalidFormat)
        );
        let mut changed = fields.clone();
        *changed[3].as_bytes_mut().unwrap().first_mut().unwrap() ^= 1;
        assert_eq!(
            verify(&encode(&Value::Array(changed.into())), PAYLOAD, AAD).err(),
            Some(CoseError::InvalidSignature)
        );
        let mut changed = fields;
        for length in [
            0,
            signature_len.checked_sub(1).unwrap(),
            signature_len.checked_add(1).unwrap(),
        ] {
            changed[3] = Value::Bytes(vec![0; length]);
            assert_eq!(
                verify(&encode(&Value::Array(changed.to_vec())), PAYLOAD, AAD).err(),
                Some(CoseError::InvalidSignatureEncoding)
            );
        }
    }
}

fn assert_raw_signature(
    primitive: reallyme_cose::Algorithm,
    key: &[u8],
    fields: &[Value; 4],
    aad: &[u8],
) {
    let structure = encode(&Value::Array(vec![
        Value::Text("Signature1".to_owned()),
        fields[0].clone(),
        Value::Bytes(aad.to_vec()),
        Value::Bytes(PAYLOAD.to_vec()),
    ]));
    // Verify the wire bstr directly with Crypto against an independently
    // encoded RFC 9052 Sig_structure.
    dispatch::verify(primitive, key, &structure, fields[3].as_bytes().unwrap()).unwrap();
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn x5chain_count_individual_size_and_total_size_are_bounded() {
    let suite = CoseSignatureAlgorithm::MlDsa87;
    let policy = CosePolicy::new()
        .allow_cose_algorithm(suite)
        .unwrap()
        .with_allow_unprotected_x5chain(true)
        .with_max_cose_sign1_bytes(MAX_COSE_SIGN1_BYTES.checked_mul(2).unwrap());
    let sign = |chain| {
        cose_sign1_with_signature_algorithm_and_external_aad(
            suite,
            PAYLOAD,
            &SEED,
            None,
            &[],
            CoseSign1EncodeOptions::new()
                .with_max_cose_sign1_bytes(policy.max_cose_sign1_bytes())
                .with_x5chain_der(chain)
                .with_x5chain_header_placement(X5ChainHeaderPlacement::Unprotected),
        )
    };
    let (public, _) = dispatch::derive_keypair(suite.crypto_algorithm().unwrap(), &SEED).unwrap();
    let maximum_chain = vec![
        vec![1; MAX_COSE_X5CHAIN_CERTIFICATE_BYTES];
        MAX_COSE_X5CHAIN_TOTAL_BYTES
            .checked_div(MAX_COSE_X5CHAIN_CERTIFICATE_BYTES)
            .unwrap()
    ];
    let maximum_count = vec![vec![1]; MAX_COSE_X5CHAIN_CERTIFICATES];
    let at_count_limit = sign(maximum_count.clone()).unwrap();
    let verified =
        cose_verify1_with_x5chain_and_exact_algorithm(&at_count_limit, &policy, |_, received| {
            assert_eq!(received, maximum_count);
            Some(public.clone())
        })
        .unwrap();
    assert_eq!(*verified.x5chain_der, maximum_count);
    let attached = sign(maximum_chain.clone()).unwrap();
    let verified =
        cose_verify1_with_x5chain_and_exact_algorithm(&attached, &policy, |_, received| {
            assert_eq!(received, maximum_chain);
            Some(public.clone())
        })
        .unwrap();
    assert_eq!(*verified.x5chain_der, maximum_chain);
    let excessive_total = {
        let mut chain = maximum_chain;
        chain.push(vec![1]);
        chain
    };
    for chain in [
        vec![vec![1]; MAX_COSE_X5CHAIN_CERTIFICATES.checked_add(1).unwrap()],
        vec![vec![
            1;
            MAX_COSE_X5CHAIN_CERTIFICATE_BYTES
                .checked_add(1)
                .unwrap()
        ]],
        excessive_total,
    ] {
        assert_eq!(
            sign(chain.clone()).err(),
            Some(CoseError::ResourceLimitExceeded)
        );
        let mut fields: [Value; 4] = decode(&attached).into_array().unwrap().try_into().unwrap();
        let header = match chain.as_slice() {
            [certificate] => Value::Bytes(certificate.clone()),
            _ => Value::Array(chain.into_iter().map(Value::Bytes).collect()),
        };
        fields[1] = encode_x5chain(header);
        assert_chain_limit(&encode(&Value::Array(fields.into())), &policy);
    }
}

fn assert_chain_limit(encoded: &[u8], policy: &CosePolicy) {
    assert_eq!(
        cose_verify1_with_x5chain_and_exact_algorithm(encoded, policy, |_, _| None).err(),
        Some(CoseError::ResourceLimitExceeded),
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn existing_fully_specified_ecdsa_identifiers_are_preserved() {
    for (id, registration) in [
        (-51, CoseSignatureAlgorithm::Esp384),
        (-52, CoseSignatureAlgorithm::Esp512),
    ] {
        assert_eq!(
            CoseSignatureAlgorithm::from_identifier(id),
            Ok(registration)
        );
        assert_eq!(registration.identifier(), id);
    }
}
