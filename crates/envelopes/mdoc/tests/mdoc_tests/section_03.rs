// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn device_response_rejects_too_many_documents() {
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let (device_public_key, device_private_key) = issuer_keys();
    let kid = b"issuer-kid-1".to_vec();
    let issuer_signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: issuer_private_key.as_slice(),
        kid: Some(kid.as_slice()),
    };
    let device_signer = CoseDeviceAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: device_private_key.as_slice(),
        kid: None,
    };
    let (document, _) = build_mso_mdoc(
        &valid_config_for_device_key(&device_public_key),
        &sample_elements(),
        &issuer_signer,
    )
    .unwrap();
    let session_transcript = session_transcript_cbor();
    let response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed: document,
            session_transcript_cbor: session_transcript.clone(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &device_signer,
    )
    .unwrap();
    let mut decoded = decode_mdoc_device_response_cbor(&response).unwrap();
    let first = decoded.documents[0].clone();
    decoded.documents = vec![first; MAX_MDOC_DEVICE_RESPONSE_DOCUMENTS + 1];
    let oversized = encode_mdoc_device_response_cbor(&decoded).unwrap();

    let err = match verify_mdoc_device_response(
        &oversized,
        resolver_for_kid(kid, issuer_public_key),
        &session_transcript,
        1_700_000_001,
    ) {
        Ok(_) => MdocEnvelopeError::UnsupportedOperation,
        Err(err) => err,
    };

    assert_eq!(IdentityReason::from(err), IdentityReason::from(MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::TooManyDocuments)));
}
#[test]
fn device_response_rejects_unsupported_version() {
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let (device_public_key, device_private_key) = issuer_keys();
    let kid = b"issuer-kid-1".to_vec();
    let issuer_signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: issuer_private_key.as_slice(),
        kid: Some(kid.as_slice()),
    };
    let device_signer = CoseDeviceAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: device_private_key.as_slice(),
        kid: None,
    };
    let (document, _) = build_mso_mdoc(
        &valid_config_for_device_key(&device_public_key),
        &sample_elements(),
        &issuer_signer,
    )
    .unwrap();
    let session_transcript = session_transcript_cbor();
    let response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed: document,
            session_transcript_cbor: session_transcript.clone(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &device_signer,
    )
    .unwrap();
    let mut decoded = decode_mdoc_device_response_cbor(&response).unwrap();
    decoded.version = "9.9".to_owned();
    let unsupported = encode_mdoc_device_response_cbor(&decoded).unwrap();

    let err = match verify_mdoc_device_response(
        &unsupported,
        resolver_for_kid(kid, issuer_public_key),
        &session_transcript,
        1_700_000_001,
    ) {
        Ok(_) => MdocEnvelopeError::UnsupportedOperation,
        Err(err) => err,
    };

    assert_eq!(IdentityReason::from(err), IdentityReason::from(MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::UnsupportedDeviceResponseVersion)));
}

#[test]
fn device_response_rejects_error_status() {
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let (device_public_key, device_private_key) = issuer_keys();
    let kid = b"issuer-kid-1".to_vec();
    let issuer_signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: issuer_private_key.as_slice(),
        kid: Some(kid.as_slice()),
    };
    let device_signer = CoseDeviceAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: device_private_key.as_slice(),
        kid: None,
    };
    let (document, _) = build_mso_mdoc(
        &valid_config_for_device_key(&device_public_key),
        &sample_elements(),
        &issuer_signer,
    )
    .unwrap();
    let session_transcript = session_transcript_cbor();
    let response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed: document,
            session_transcript_cbor: session_transcript.clone(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &device_signer,
    )
    .unwrap();
    let mut decoded = decode_mdoc_device_response_cbor(&response).unwrap();
    decoded.status = 10;
    let error_status = encode_mdoc_device_response_cbor(&decoded).unwrap();

    let err = match verify_mdoc_device_response(
        &error_status,
        resolver_for_kid(kid, issuer_public_key),
        &session_transcript,
        1_700_000_001,
    ) {
        Ok(_) => MdocEnvelopeError::UnsupportedOperation,
        Err(err) => err,
    };

    assert_eq!(IdentityReason::from(err), IdentityReason::from(MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceResponseStatus)));
}

#[test]
fn device_response_rejects_empty_documents() {
    let response = CiboriumValue::Map(vec![
        (
            CiboriumValue::Text("version".to_owned()),
            CiboriumValue::Text("1.0".to_owned()),
        ),
        (
            CiboriumValue::Text("documents".to_owned()),
            CiboriumValue::Array(Vec::new()),
        ),
        (
            CiboriumValue::Text("status".to_owned()),
            CiboriumValue::Integer(0_u64.into()),
        ),
    ]);

    let err = match verify_mdoc_device_response(
        &ciborium_bytes(&response),
        |_algorithm, _kid| None,
        &session_transcript_cbor(),
        1_700_000_001,
    ) {
        Ok(_) => MdocEnvelopeError::UnsupportedOperation,
        Err(err) => err,
    };

    assert_eq!(IdentityReason::from(err), IdentityReason::from(MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MalformedDeviceResponse)));
}

struct VectorRandom(u64);
impl reallyme_crypto::csprng::SecureRandom for VectorRandom {
    fn fill_secure(
        &mut self,
        output: &mut [u8],
        _: reallyme_crypto::core::RngOutputKind,
    ) -> Result<(), reallyme_crypto::core::CryptoError> {
        self.0 += 1;
        for (destination, source) in output.iter_mut().zip(self.0.to_be_bytes().iter().cycle()) {
            *destination = *source;
        }
        Ok(())
    }
}

#[test]
fn issuance_is_order_independent_with_fixed_entropy() {
    let (issuer_public_key, issuer_private_key) = issuer_keys();
    let kid = b"issuer-kid-1".to_vec();
    let signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: issuer_private_key.as_slice(),
        kid: Some(kid.as_slice()),
    };
    let mut reversed = sample_elements();
    reversed.reverse();

    let (first_document, first_mso) = reallyme_mdoc::issue::build_mso_mdoc_with_random(
        &valid_config(),
        &sample_elements(),
        &signer,
        &mut VectorRandom(0),
    )
    .unwrap();
    let (second_document, second_mso) = reallyme_mdoc::issue::build_mso_mdoc_with_random(
        &valid_config(),
        &reversed,
        &signer,
        &mut VectorRandom(0),
    )
    .unwrap();

    verify_issuer_signed_mdoc(
        &first_document,
        resolver_for_kid(kid.clone(), issuer_public_key),
        1_700_000_001,
    )
    .unwrap();
    assert_eq!(first_mso.value_digests, second_mso.value_digests);
    assert!(first_document.issuer_signed.name_spaces == second_document.issuer_signed.name_spaces);
}

#[test]
fn explicit_draft_profile_accepts_known_major_future_minor_device_response() {
    let (issuer_public, issuer_private) = issuer_keys();
    let (device_public, device_private) = issuer_keys();
    let kid = b"future-minor-issuer".to_vec();
    let signer = CoseIssuerAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: &issuer_private,
        kid: Some(&kid),
    };
    let (document, _) = build_mso_mdoc(
        &valid_config_for_device_key(&device_public),
        &sample_elements(),
        &signer,
    )
    .unwrap();
    let transcript = session_transcript_cbor();
    let device_signer = CoseDeviceAuthSigner {
        alg: Algorithm::Ed25519,
        private_key: &device_private,
        kid: None,
    };
    let encoded = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed: document,
            session_transcript_cbor: transcript.clone(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &device_signer,
    )
    .unwrap();
    let mut response = decode_mdoc_device_response_cbor(&encoded).unwrap();
    response.version = "1.77".into();
    let encoded = encode_mdoc_device_response_cbor(&response).unwrap();
    assert!(((verify_mdoc_device_response(
            &encoded,
            resolver_for_kid(kid.clone(), issuer_public.clone()),
            &transcript,
            1_700_000_001
        )).err().map(IdentityReason::from) == Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::UnsupportedDeviceResponseVersion
        )))));
    reallyme_mdoc::verify_mdoc_device_response_with_profile(
        &encoded,
        reallyme_mdoc::MdocValidationProfile::Edition2Draft,
        resolver_for_kid(kid.clone(), issuer_public.clone()),
        &transcript,
        1_700_000_001,
    )
    .unwrap();
    response.version = "2.0".into();
    let encoded = encode_mdoc_device_response_cbor(&response).unwrap();
    assert!(((reallyme_mdoc::verify_mdoc_device_response_with_profile(
            &encoded,
            reallyme_mdoc::MdocValidationProfile::Edition2Draft,
            resolver_for_kid(kid, issuer_public),
            &transcript,
            1_700_000_001
        )).err().map(IdentityReason::from) == Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::UnsupportedDeviceResponseVersion
        )))));
}
