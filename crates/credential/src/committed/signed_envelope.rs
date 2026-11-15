// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use buffa::{DecodeOptions, Message};
use codec_cbor::{encode_dag_cbor, CborValue};

use crate::committed::{
    canonical::canonical_credential_bytes,
    error::VcError,
    model::{CredentialEnvelope, Signature},
};
use reallyme_credential_claims::{
    public_key_ref_from_proto, public_key_ref_to_proto, validate_public_key_ref,
    CredentialAlgorithm,
};
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;

use ciborium::de::from_reader;
use ciborium::value::Value;
use std::io::Cursor;

const MAX_SIGNED_ENVELOPE_BYTES: usize = 1024 * 1024;
const MAX_CANONICAL_CREDENTIAL_BYTES: usize = 960 * 1024;
const MAX_VERIFICATION_KEY_BYTES: usize = 64 * 1024;
const MAX_SIGNATURE_BYTES: usize = 8192;

fn validate_nonempty_bounded_length(value: &[u8], maximum: usize) -> Result<(), VcError> {
    if value.is_empty() || value.len() > maximum {
        Err(VcError::InvalidCredential)
    } else {
        Ok(())
    }
}

/// A self-contained “signed envelope” wrapper.
///
/// Encoded as canonical DAG-CBOR map:
/// {
/// "vc_canon": bstr, // canonical bytes (signature excluded)
/// "verification_key": bstr, // canonical credential PublicKeyRef protobuf
/// "sig": bstr // raw signature bytes
/// }
///
/// Serialized envelope bytes suitable for VC-JWT embedding, storage, or transport.
/// Verification is: verify(sig, vc_canon).
pub fn encode_signed_envelope_cbor(envelope: &CredentialEnvelope) -> Result<Vec<u8>, VcError> {
    let vc_canon = canonical_credential_bytes(envelope).map_err(|_| VcError::Canonicalization)?;
    validate_nonempty_bounded_length(&vc_canon, MAX_CANONICAL_CREDENTIAL_BYTES)?;

    let sig = &envelope.issuer_signature;
    if sig.raw_rs.is_empty()
        || sig.raw_rs.len() > MAX_SIGNATURE_BYTES
        || validate_public_key_ref(&sig.verification_key).is_err()
        || !matches!(
            sig.verification_key.alg,
            CredentialAlgorithm::Ed25519
                | CredentialAlgorithm::P256
                | CredentialAlgorithm::Secp256k1
                | CredentialAlgorithm::MlDsa44
                | CredentialAlgorithm::MlDsa65
                | CredentialAlgorithm::MlDsa87
        )
    {
        return Err(VcError::InvalidCredential);
    }
    let verification_key = public_key_ref_to_proto(&sig.verification_key).encode_to_vec();
    validate_nonempty_bounded_length(&verification_key, MAX_VERIFICATION_KEY_BYTES)?;

    let value = CborValue::Map(vec![
        ("vc_canon".into(), CborValue::Bytes(vc_canon)),
        (
            "verification_key".into(),
            CborValue::Bytes(verification_key),
        ),
        ("sig".into(), CborValue::Bytes(sig.raw_rs.clone())),
    ]);

    encode_dag_cbor(&value).map_err(|_| VcError::Canonicalization)
}

/// Extracts (canonical bytes, signature) from the signed envelope wrapper.
///
/// This is **interop CBOR decoding**:
/// - accepts valid CBOR
/// - does NOT enforce canonical ordering
/// - does NOT re-encode
///
/// Canonicality is guaranteed by the encoder side.
pub fn decode_signed_envelope_cbor(bytes: &[u8]) -> Result<(Vec<u8>, Signature), VcError> {
    validate_nonempty_bounded_length(bytes, MAX_SIGNED_ENVELOPE_BYTES)?;
    let mut reader = Cursor::new(bytes);
    let v: Value = from_reader(&mut reader).map_err(|_| VcError::InvalidCredential)?;
    let consumed = usize::try_from(reader.position()).map_err(|_| VcError::InvalidCredential)?;
    if consumed != bytes.len() {
        return Err(VcError::InvalidCredential);
    }

    let m = match v {
        Value::Map(m) => m,
        _ => return Err(VcError::InvalidCredential),
    };

    let mut vc_canon: Option<Vec<u8>> = None;
    let mut verification_key: Option<Vec<u8>> = None;
    let mut sig_bytes: Option<Vec<u8>> = None;

    for (k, val) in m {
        let key = match k {
            Value::Text(s) => s,
            _ => return Err(VcError::InvalidCredential),
        };

        match (key.as_str(), val) {
            ("vc_canon", Value::Bytes(value)) => {
                validate_nonempty_bounded_length(&value, MAX_CANONICAL_CREDENTIAL_BYTES)?;
                if vc_canon.is_some() {
                    return Err(VcError::InvalidCredential);
                }
                vc_canon = Some(value);
            }
            ("verification_key", Value::Bytes(value)) => {
                validate_nonempty_bounded_length(&value, MAX_VERIFICATION_KEY_BYTES)?;
                if verification_key.is_some() {
                    return Err(VcError::InvalidCredential);
                }
                verification_key = Some(value);
            }
            ("sig", Value::Bytes(value)) => {
                validate_nonempty_bounded_length(&value, MAX_SIGNATURE_BYTES)?;
                if sig_bytes.is_some() {
                    return Err(VcError::InvalidCredential);
                }
                sig_bytes = Some(value);
            }
            _ => return Err(VcError::InvalidCredential),
        }
    }

    let vc_canon = vc_canon.ok_or(VcError::InvalidCredential)?;
    let verification_key = verification_key.ok_or(VcError::InvalidCredential)?;
    // Guarded fields omit unknown-field storage. Reject unknown fields throughout
    // the key tree before an unrecognized value could be discarded.
    let verification_key_proto = DecodeOptions::new()
        .with_max_message_size(MAX_VERIFICATION_KEY_BYTES)
        .reject_unknown_fields()
        .decode::<credential_pb::PublicKeyRef>(&mut verification_key.as_slice())
        .map_err(|_| VcError::InvalidCredential)?;
    let verification_key = public_key_ref_from_proto(&verification_key_proto)
        .map_err(|_| VcError::InvalidCredential)?;
    let sig_bytes = sig_bytes.ok_or(VcError::InvalidCredential)?;

    Ok((
        vc_canon,
        Signature {
            verification_key,
            raw_rs: sig_bytes,
        },
    ))
}
