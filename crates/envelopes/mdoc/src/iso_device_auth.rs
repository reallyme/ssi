// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::signing_provider::MessageSigner as DeviceSigner;
use ciborium::value::Value;
use reallyme_cose::api::contract::{
    CoseContainerPolicy, CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy,
};
use reallyme_cose::containers::{
    inspect_peer_key, sign_container, verify_container, ContainerContent, ContainerError,
    ContainerErrorReason, ContainerLimits, ContainerPolicy, ContainerSignRequest,
    ContainerVerifyRequest, CryptoPeerKeyValidator, CryptoVerificationKey, OptionalKeyPolicy,
    PeerKeyUsage, SignatureSuite, SigningContent, ValidatedPeerKey, VerificationSource,
};
use reallyme_cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};
use reallyme_cose::Algorithm;
use reallyme_crypto::{dispatch, sha2};
use zeroize::Zeroizing;

use crate::cbor::{encode_value_to_bytes, ZeroizingCborValue};
use crate::{MdocEnvelopeError, MdocInvalidInputReason};

// RFC 9052 COSE header labels. The algorithm's value comes from the generated
// COSE registration selector, including when multiple registrations share a curve.
const HEADER_ALGORITHM: u8 = 1;
const HEADER_KEY_ID: u8 = 4;
const EMPTY_HEADER_MAP: &[u8] = &[0xa0];

pub(super) fn iso_device_suite(
    algorithm: Algorithm,
) -> Result<Option<SignatureSuite>, ContainerError> {
    use Iso18013SignatureAlgorithm::{EdDsa, Es256, Es384, Es512};
    use Iso18013SignatureCurve::{Ed25519, P256, P384, P521};
    let (registration, curve) = match algorithm {
        Algorithm::P256 => (Es256, P256),
        Algorithm::P384 => (Es384, P384),
        Algorithm::P521 => (Es512, P521),
        Algorithm::Ed25519 => (EdDsa, Ed25519),
        _ => return Ok(None),
    };
    SignatureSuite::iso(registration, curve).map(Some)
}

pub(super) fn sign(
    algorithm: Algorithm,
    suite: SignatureSuite,
    private_key: &[u8],
    kid: Option<&[u8]>,
    payload: &[u8],
) -> Result<Vec<u8>, MdocEnvelopeError> {
    let limits = ContainerLimits::default();
    if kid.is_some_and(|kid| kid.len() > limits.encoded_bytes) {
        return Err(MdocEnvelopeError::Signing);
    }
    let mut headers = vec![(
        Value::Integer(HEADER_ALGORITHM.into()),
        Value::Integer(suite.registration().identifier().into()),
    )];
    if let Some(kid) = kid.filter(|kid| !kid.is_empty()) {
        headers.push((
            Value::Integer(HEADER_KEY_ID.into()),
            Value::Bytes(kid.to_vec()),
        ));
    }
    let headers = ZeroizingCborValue::new(Value::Map(headers));
    let protected =
        Zeroizing::new(encode_value_to_bytes(&headers).map_err(|source| {
            MdocEnvelopeError::from_component(source, MdocEnvelopeError::Signing)
        })?);
    let (public, private) = dispatch::derive_keypair(algorithm, private_key).map_err(|error| {
        let context = if error == dispatch::AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM {
            MdocEnvelopeError::UnsupportedOperation
        } else {
            MdocEnvelopeError::Signing
        };
        MdocEnvelopeError::from_component(error, context)
    })?;
    let key = bind_key(suite, Zeroizing::new(public)).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::Signing).into(),
        ))
    })?;
    let signer = DeviceSigner {
        algorithm,
        private: &private,
        key,
    };
    let signed = sign_container(
        ContainerSignRequest {
            protected_headers: &protected,
            unprotected_headers: EMPTY_HEADER_MAP,
            content: SigningContent::Detached(payload),
            external_aad: &[],
            policy: device_policy(crate::MdocValidationProfile::Iso18013_5_2021)
                .map_err(|_| MdocEnvelopeError::Signing)?,
            allowed_suites: &[suite],
            limits,
        },
        &signer,
    )
    .map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::Signing).into(),
        ))
    })?;
    Ok(signed.encoded().to_vec())
}

pub(crate) fn verify(
    suite: SignatureSuite,
    public_key: Zeroizing<Vec<u8>>,
    encoded: &[u8],
    payload: &[u8],
    profile: crate::MdocValidationProfile,
) -> Result<(), MdocEnvelopeError> {
    let key = bind_key(suite, public_key).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            invalid_device_key().into(),
        ))
    })?;
    let policy = device_policy(profile).map_err(|_| MdocEnvelopeError::InvalidDeviceSignature)?;
    verify_container(
        ContainerVerifyRequest {
            encoded,
            content: ContainerContent::Detached(payload),
            external_aad: &[],
            policy,
            allowed_suites: &[suite],
            limits: ContainerLimits::default(),
        },
        VerificationSource::Key(&key),
    )
    .map(drop)
    .map_err(|error| {
        let context = match error.reason() {
            ContainerErrorReason::Algorithm | ContainerErrorReason::KeyAlgorithmMismatch => {
                MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::DeviceKeyAlgorithmMismatch)
            }
            _ => MdocEnvelopeError::InvalidDeviceSignature,
        };
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            context.into(),
        ))
    })
}

pub(crate) fn public_key(
    suite: SignatureSuite,
    encoded: &[u8],
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    // A key's optional algorithm is an authenticated restriction. A modern
    // registration cannot authorize an ISO alias merely because both use
    // the same named curve and mathematical primitive.
    let key = inspect_device_key(suite, encoded).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            invalid_device_key().into(),
        ))
    })?;
    Ok(Zeroizing::new(key.public_view().public_material().to_vec()))
}

fn inspect_device_key(
    suite: SignatureSuite,
    encoded: &[u8],
) -> Result<ValidatedPeerKey, ContainerError> {
    inspect_peer_key(
        encoded,
        PeerKeyUsage::Signature(suite),
        OptionalKeyPolicy::Cose,
    )
    .and_then(|key| key.validate(&CryptoPeerKeyValidator))
}

fn device_policy(profile: crate::MdocValidationProfile) -> Result<ContainerPolicy, ContainerError> {
    let profile = match profile {
        crate::MdocValidationProfile::Iso18013_5_2021 => CoseContainerProfile::Iso2021,
        crate::MdocValidationProfile::Edition2Draft => CoseContainerProfile::IsoEdition2Dis,
    };
    let policy = CoseContainerPolicy::default()
        .with_profile(profile)
        .with_purpose(CoseContainerPurpose::DeviceAuthentication)
        .with_envelope(CoseEnvelopePolicy::Untagged);
    ContainerPolicy::try_from(&policy)
}

fn bind_key(
    suite: SignatureSuite,
    bytes: Zeroizing<Vec<u8>>,
) -> Result<CryptoVerificationKey, ContainerError> {
    let context = Zeroizing::new(sha2::digest(&bytes).into_bytes());
    CryptoVerificationKey::new(suite, bytes, *context)
}

pub(super) const fn invalid_device_key() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceAuthentication)
}
