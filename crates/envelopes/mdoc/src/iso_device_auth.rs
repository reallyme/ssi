// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use reallyme_cose::api::contract::{
    CoseContainerPolicy, CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy,
};
use reallyme_cose::containers::{
    inspect_peer_key, sign_container, verify_container, ContainerContent, ContainerError,
    ContainerErrorReason, ContainerLimits, ContainerPolicy, ContainerSignRequest, ContainerSigner,
    ContainerVerifyRequest, CryptoPeerKeyValidator, CryptoVerificationKey, OptionalKeyPolicy,
    PeerKeyUsage, SignatureEncoding, SignatureSuite, SigningContent, SigningInput, SigningMode,
    ValidatedPeerKey, VerificationKey, VerificationSource,
};
use reallyme_cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};
use reallyme_cose::{Algorithm, CoseSignatureAlgorithm};
use reallyme_crypto::{dispatch, sha2};
use zeroize::Zeroizing;

use crate::cbor::{cbor_value_to_bytes, ZeroizingCborValue};
use crate::{MdocEnvelopeError, MdocInvalidInputReason};

// RFC 9052 COSE header labels. The algorithm's value comes from the generated
// COSE registration selector, including when multiple registrations share a curve.
const HEADER_ALGORITHM: u8 = 1;
const HEADER_KEY_ID: u8 = 4;
const EMPTY_HEADER_MAP: &[u8] = &[0xa0];

pub(super) fn nist_device_suite(
    algorithm: Algorithm,
) -> Result<Option<SignatureSuite>, ContainerError> {
    use Iso18013SignatureAlgorithm::{Es256, Es384, Es512};
    use Iso18013SignatureCurve::{P256, P384, P521};
    let (registration, curve) = match algorithm {
        Algorithm::P256 => (Es256, P256),
        Algorithm::P384 => (Es384, P384),
        Algorithm::P521 => (Es512, P521),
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
        Zeroizing::new(cbor_value_to_bytes(&headers).map_err(|_| MdocEnvelopeError::Signing)?);
    let (public, private) = dispatch::derive_keypair(algorithm, private_key).map_err(|error| {
        if error == dispatch::AlgorithmError::PROVIDER_UNSUPPORTED_ALGORITHM {
            return MdocEnvelopeError::UnsupportedOperation;
        }
        MdocEnvelopeError::Signing
    })?;
    let key = bind_key(suite, Zeroizing::new(public)).map_err(|_| MdocEnvelopeError::Signing)?;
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
            policy: device_policy().map_err(|_| MdocEnvelopeError::Signing)?,
            allowed_suites: &[suite],
            limits,
        },
        &signer,
    )
    .map_err(|_| MdocEnvelopeError::Signing)?;
    Ok(signed.encoded().to_vec())
}

pub(super) fn verify(
    suite: SignatureSuite,
    public_key: Zeroizing<Vec<u8>>,
    encoded: &[u8],
    payload: &[u8],
) -> Result<(), MdocEnvelopeError> {
    let key = bind_key(suite, public_key).map_err(|_| invalid_device_key())?;
    let policy = device_policy().map_err(|_| MdocEnvelopeError::InvalidDeviceSignature)?;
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
    .map_err(|error| match error.reason() {
        ContainerErrorReason::Algorithm | ContainerErrorReason::KeyAlgorithmMismatch => {
            MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::DeviceKeyAlgorithmMismatch)
        }
        _ => MdocEnvelopeError::InvalidDeviceSignature,
    })
}

pub(super) fn public_key(
    suite: SignatureSuite,
    encoded: &[u8],
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    let key = inspect_device_key(suite, encoded).or_else(|_| {
        // Accept SSI's modern COSE_Key label for the same curve while requiring
        // the exact ISO registration on the DeviceAuth signature itself.
        use CoseSignatureAlgorithm::{Esp256, Esp384, Esp512};
        let registration = match suite.curve() {
            Iso18013SignatureCurve::P256 => Esp256,
            Iso18013SignatureCurve::P384 => Esp384,
            Iso18013SignatureCurve::P521 => Esp512,
            _ => return Err(ContainerErrorReason::Algorithm.into()),
        };
        inspect_device_key(SignatureSuite::modern(registration)?, encoded)
    });
    let key = key.map_err(|_| invalid_device_key())?;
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

fn device_policy() -> Result<ContainerPolicy, ContainerError> {
    let policy = CoseContainerPolicy::default()
        .with_profile(CoseContainerProfile::Iso2021)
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

// The COSE provider port borrows the protected key for one operation, so
// neither the private key nor a serialized handle enters the request.
struct DeviceSigner<'a> {
    algorithm: Algorithm,
    private: &'a [u8],
    key: CryptoVerificationKey,
}

impl ContainerSigner for DeviceSigner<'_> {
    fn verification_key(&self) -> &dyn VerificationKey {
        &self.key
    }

    fn input_mode(&self) -> SigningMode {
        SigningMode::Message
    }

    fn signature_encoding(&self) -> SignatureEncoding {
        SignatureEncoding::EcdsaDer
    }

    fn sign(&self, input: SigningInput<'_>) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let SigningInput::Message(message) = input else {
            return Err(ContainerErrorReason::SigningInput.into());
        };
        dispatch::sign(self.algorithm, self.private, message)
            .map(Zeroizing::new)
            .map_err(|_| ContainerErrorReason::Backend.into())
    }
}
