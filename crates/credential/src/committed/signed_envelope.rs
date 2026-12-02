// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use buffa::{DecodeOptions, Message};
use reallyme_codec::cbor::{
    encode_dag_cbor,
    general::{validate_exact, Frame, Limits, MajorType, Profile},
    CborValue,
};
use reallyme_ssi_proto::GuardedBytes;
use zeroize::Zeroizing;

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
use reallyme_ssi_proto::generated::proto::identity::credential::v1::SignedCredentialTransport;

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
    let vc_canon = GuardedBytes::from(
        canonical_credential_bytes(envelope)
            .map_err(|source| VcError::from_component(source, VcError::Canonicalization))?,
    );
    validate_nonempty_bounded_length(vc_canon.as_slice(), MAX_CANONICAL_CREDENTIAL_BYTES)?;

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
    let verification_key =
        GuardedBytes::from(public_key_ref_to_proto(&sig.verification_key).encode_to_vec());
    validate_nonempty_bounded_length(verification_key.as_slice(), MAX_VERIFICATION_KEY_BYTES)?;

    let transport = SignedCredentialTransport {
        vc_canon: Some(vc_canon),
        verification_key: Some(verification_key),
        sig: Some(sig.raw_rs.clone().into()),
    };
    encode_legacy_transport(transport)
}

fn encode_legacy_transport(mut transport: SignedCredentialTransport) -> Result<Vec<u8>, VcError> {
    let value = CborValue::Map(vec![
        (
            SignedCredentialTransport::CBOR_KEY_VC_CANON.into(),
            CborValue::Bytes(take_bytes(required_bytes(transport.vc_canon.take())?)),
        ),
        (
            SignedCredentialTransport::CBOR_KEY_VERIFICATION_KEY.into(),
            CborValue::Bytes(take_bytes(required_bytes(
                transport.verification_key.take(),
            )?)),
        ),
        (
            SignedCredentialTransport::CBOR_KEY_SIG.into(),
            CborValue::Bytes(take_bytes(required_bytes(transport.sig.take())?)),
        ),
    ]);
    encode_dag_cbor(&value).map_err(|_| VcError::Canonicalization)
}

/// Extracts the canonical credential bytes and signature from the legacy
/// signed-envelope map. The decoder accepts received CBOR ordering without
/// re-encoding the authenticated bytes.
pub fn decode_signed_envelope_cbor(bytes: &[u8]) -> Result<(Vec<u8>, Signature), VcError> {
    let mut transport = decode_legacy_transport(bytes)?;
    let key = transport
        .verification_key
        .as_ref()
        .ok_or(VcError::InvalidCredential)?;
    // Guarded fields omit unknown-field storage. Reject unknown fields throughout
    // the key tree before an unrecognized value could be discarded.
    let verification_key_proto = DecodeOptions::new()
        .with_max_message_size(MAX_VERIFICATION_KEY_BYTES)
        .reject_unknown_fields()
        .decode_from_slice::<credential_pb::PublicKeyRef>(key.as_slice())
        .map_err(|_| VcError::InvalidCredential)?;
    let verification_key = public_key_ref_from_proto(&verification_key_proto)
        .map_err(|source| VcError::from_component(source, VcError::InvalidCredential))?;

    let payload = required_bytes(transport.vc_canon.take())?;
    let signature = required_bytes(transport.sig.take())?;
    Ok((
        take_bytes(payload),
        Signature {
            verification_key,
            raw_rs: take_bytes(signature),
        },
    ))
}

fn decode_legacy_transport(bytes: &[u8]) -> Result<SignedCredentialTransport, VcError> {
    let limits = Limits::default()
        .with_input_bytes(MAX_SIGNED_ENVELOPE_BYTES)
        .map_err(|_| VcError::InvalidCredential)?;
    let item = validate_exact(bytes, Profile::received(), limits)
        .map_err(|_| VcError::InvalidCredential)?;
    if item.frame().header().major_type() != MajorType::Map {
        return Err(VcError::InvalidCredential);
    }

    let mut transport = SignedCredentialTransport::default();
    let mut fields = item.children().map_err(|_| VcError::InvalidCredential)?;
    while let Some(key) = fields.next() {
        let key = key.map_err(|_| VcError::InvalidCredential)?;
        if key.frame().header().major_type() != MajorType::Text {
            return Err(VcError::InvalidCredential);
        }
        let name = collect_string(key.frame(), SignedCredentialTransport::MAX_CBOR_KEY_BYTES)?;
        let value = fields
            .next()
            .ok_or(VcError::InvalidCredential)?
            .map_err(|_| VcError::InvalidCredential)?;
        if value.frame().header().major_type() != MajorType::Bytes {
            return Err(VcError::InvalidCredential);
        }
        let (slot, maximum) = match core::str::from_utf8(&name)
            .map_err(|_| VcError::InvalidCredential)?
        {
            SignedCredentialTransport::CBOR_KEY_VC_CANON => {
                (&mut transport.vc_canon, MAX_CANONICAL_CREDENTIAL_BYTES)
            }
            SignedCredentialTransport::CBOR_KEY_VERIFICATION_KEY => {
                (&mut transport.verification_key, MAX_VERIFICATION_KEY_BYTES)
            }
            SignedCredentialTransport::CBOR_KEY_SIG => (&mut transport.sig, MAX_SIGNATURE_BYTES),
            _ => return Err(VcError::InvalidCredential),
        };
        if slot.is_some() {
            return Err(VcError::InvalidCredential);
        }
        let mut data = collect_string(value.frame(), maximum)?;
        *slot = Some(core::mem::take(&mut *data).into());
    }
    if transport.vc_canon.is_none()
        || transport.verification_key.is_none()
        || transport.sig.is_none()
    {
        return Err(VcError::InvalidCredential);
    }
    Ok(transport)
}

// Measure the complete string before allocation so fragmented input cannot
// cause reallocation of a buffer that already contains credential data.
fn collect_string(frame: &Frame<'_>, maximum: usize) -> Result<Zeroizing<Vec<u8>>, VcError> {
    let chunks = || {
        frame
            .string_chunks()
            .map_err(|_| VcError::InvalidCredential)
    };
    let length = chunks()?.try_fold(0_usize, |length, chunk| {
        let chunk = chunk.map_err(|_| VcError::InvalidCredential)?;
        length
            .checked_add(chunk.len())
            .filter(|length| *length <= maximum)
            .ok_or(VcError::InvalidCredential)
    })?;
    if length == 0 {
        return Err(VcError::InvalidCredential);
    }
    let mut data = Zeroizing::new(Vec::new());
    data.try_reserve_exact(length)
        .map_err(|_| VcError::InvalidCredential)?;
    for chunk in chunks()? {
        data.extend_from_slice(chunk.map_err(|_| VcError::InvalidCredential)?);
    }
    Ok(data)
}

fn required_bytes(value: Option<GuardedBytes>) -> Result<GuardedBytes, VcError> {
    value.ok_or(VcError::InvalidCredential)
}

fn take_bytes(value: GuardedBytes) -> Vec<u8> {
    let mut buf = value.into_zeroizing();
    core::mem::take(&mut *buf)
}

#[cfg(test)]
#[path = "signed_envelope_wire_tests.rs"]
mod wire_tests;

#[cfg(test)]
#[path = "signed_envelope_bounds_tests.rs"]
mod bounds_tests;
