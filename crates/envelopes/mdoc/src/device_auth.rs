// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MdocEnvelopeError, MdocInvalidInputReason};
use reallyme_cose::containers::SignatureSuite;
use reallyme_cose::{
    cose_key_from_slice, cose_key_signature_algorithm, cose_key_to_public_bytes,
    cose_sign1_detached, cose_verify1_detached_with_exact_algorithm, Algorithm, CosePolicy,
    CoseSignatureAlgorithm,
};
use resolve_device_key_algorithm::{curve_algorithm, resolve_device_key_algorithm};
use std::cell::Cell;
use zeroize::Zeroizing;

#[path = "resolve_device_key_algorithm.rs"]
mod resolve_device_key_algorithm;

#[path = "iso_device_auth.rs"]
pub(super) mod iso_device_auth;

#[path = "encode_device_authentication.rs"]
mod encode_device_authentication;

#[path = "verify_exact_device_authentication.rs"]
mod verify_exact_device_authentication;
pub use verify_exact_device_authentication::{
    verify_exact_device_authentication, verify_exact_device_authentication_with_mac_key,
};

#[path = "verify_device_mac.rs"]
mod verify_device_mac;

/// ISO 18013-5 DeviceAuthentication context string.
pub const DEVICE_AUTHENTICATION_CONTEXT: &str = "DeviceAuthentication";

/// Signs ISO `DeviceAuthenticationBytes` as detached COSE_Sign1 payloads.
pub trait DeviceAuthSigner {
    /// Sign exact tag-24 `DeviceAuthenticationBytes` as a detached payload.
    fn sign_device_auth(
        &self,
        device_authentication_cbor: &[u8],
    ) -> Result<Vec<u8>, MdocEnvelopeError>;
}

/// DeviceAuth signer backed by `reallyme-cose`.
pub struct CoseDeviceAuthSigner<'a> {
    /// Crypto algorithm to use for DeviceAuth. P-256, P-384 and P-521 select
    /// ISO COSE ES256, ES384 and ES512 respectively; Ed25519 selects EdDSA.
    pub alg: Algorithm,

    /// Device private key bytes accepted by the selected ReallyMe Crypto lane.
    pub private_key: &'a [u8],

    /// Optional COSE key identifier written into the protected header.
    pub kid: Option<&'a [u8]>,
}

impl DeviceAuthSigner for CoseDeviceAuthSigner<'_> {
    fn sign_device_auth(
        &self,
        device_authentication_cbor: &[u8],
    ) -> Result<Vec<u8>, MdocEnvelopeError> {
        if let Some(suite) =
            iso_device_auth::iso_device_suite(self.alg).map_err(|_| MdocEnvelopeError::Signing)?
        {
            return iso_device_auth::sign(
                self.alg,
                suite,
                self.private_key,
                self.kid,
                device_authentication_cbor,
            );
        }
        cose_sign1_detached(
            self.alg,
            device_authentication_cbor,
            self.private_key,
            self.kid,
        )
        .map(|signed| signed.to_vec())
        .map_err(|error| {
            MdocEnvelopeError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    (MdocEnvelopeError::Signing).into(),
                ),
            )
        })
    }
}

/// Input needed to build ISO 18013-5 DeviceAuthentication bytes.
pub struct DeviceAuthenticationInput<'a> {
    /// Caller-supplied SessionTranscript CBOR bytes.
    ///
    /// This crate verifies and binds the opaque ISO transcript value, but does
    /// not construct OID4VP handover or browser/DC-API transcript variants.
    pub session_transcript_cbor: &'a [u8],

    /// mdoc document type bound into the DeviceAuthentication payload.
    pub doc_type: &'a str,

    /// Exact CBOR namespace map, or the complete received tag-24
    /// `DeviceNameSpacesBytes` wrapper when available.
    pub device_name_spaces_cbor: &'a [u8],
}

/// Input needed to validate DeviceAuth against the signed MSO device key.
pub struct DeviceAuthenticationValidationInput<'a> {
    /// COSE_Sign1 bytes from `deviceAuth.deviceSignature`.
    pub device_auth: &'a [u8],

    /// COSE_Key CBOR bytes from the MobileSecurityObject deviceKeyInfo.
    pub device_key_cose_key_cbor: &'a [u8],

    /// Caller-supplied SessionTranscript CBOR bytes expected for this exchange.
    pub expected_session_transcript_cbor: &'a [u8],

    /// mdoc document type expected in DeviceAuthentication.
    pub doc_type: &'a str,

    /// CBOR bytes of `deviceSigned.nameSpaces`.
    pub device_name_spaces_cbor: &'a [u8],
}

/// Build ISO `DeviceAuthenticationBytes`, preserving received component bytes.
///
/// ISO/IEC 18013-5 signs tag 24 over a byte string containing the encoded
/// `DeviceAuthentication` array. Its fourth element is itself the tag-24
/// `DeviceNameSpacesBytes`, not the decoded namespaces map. Preserving these
/// two wrappers is required for byte-exact holder-signature interoperability.
pub fn build_device_authentication_cbor(
    input: &DeviceAuthenticationInput<'_>,
) -> Result<Vec<u8>, MdocEnvelopeError> {
    if input.session_transcript_cbor.is_empty() {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::InvalidSessionTranscript,
        ));
    }
    if input.doc_type.trim().is_empty() {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::EmptyDocType,
        ));
    }

    let mut encoded = encode_device_authentication::encode_authentication(input)?;
    Ok(core::mem::take(&mut *encoded))
}

/// Validate detached DeviceAuth and return the expected authenticated bytes.
///
/// The DeviceAuth COSE algorithm must match the algorithm bound to the MSO
/// device key's type and curve. NIST P-256, P-384 and P-521 require their exact
/// ISO signature registrations. Ed25519 requires legacy EdDSA (`-8`),
/// including when the authenticated COSE_Key omits its optional algorithm.
/// An algorithm mismatch returns
/// [`MdocInvalidInputReason::DeviceKeyAlgorithmMismatch`].
pub fn validate_device_auth(
    input: &DeviceAuthenticationValidationInput<'_>,
) -> Result<Vec<u8>, MdocEnvelopeError> {
    let mut expected = Zeroizing::new(build_device_authentication_cbor(
        &DeviceAuthenticationInput {
            session_transcript_cbor: input.expected_session_transcript_cbor,
            doc_type: input.doc_type,
            device_name_spaces_cbor: input.device_name_spaces_cbor,
        },
    )?);
    if let Some(suite) = iso_device_key_suite(input.device_key_cose_key_cbor)? {
        let public_key = iso_device_auth::public_key(suite, input.device_key_cose_key_cbor)?;
        iso_device_auth::verify(
            suite,
            public_key,
            input.device_auth,
            &expected,
            crate::MdocValidationProfile::Iso18013_5_2021,
        )?;
        return Ok(core::mem::take(&mut *expected));
    }

    let public_key = Zeroizing::new(legacy_device_public_key(input.device_key_cose_key_cbor)?);
    let device_key_algorithm = resolve_device_key_algorithm(input.device_key_cose_key_cbor)?;
    let key = cose_key_from_slice(input.device_key_cose_key_cbor).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            iso_device_auth::invalid_device_key().into(),
        ))
    })?;
    let registration = match cose_key_signature_algorithm(&key).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            iso_device_auth::invalid_device_key().into(),
        ))
    })? {
        Some(registration) => registration,
        None => match device_key_algorithm {
            Algorithm::Ed25519 => CoseSignatureAlgorithm::Ed25519,
            Algorithm::Secp256k1 => CoseSignatureAlgorithm::Es256K,
            Algorithm::MlDsa44 => CoseSignatureAlgorithm::MlDsa44,
            Algorithm::MlDsa65 => CoseSignatureAlgorithm::MlDsa65,
            Algorithm::MlDsa87 => CoseSignatureAlgorithm::MlDsa87,
            _ => return Err(iso_device_auth::invalid_device_key()),
        },
    };
    let algorithm_mismatch = Cell::new(false);
    let verified = cose_verify1_detached_with_exact_algorithm(
        input.device_auth,
        &expected,
        &[],
        &CosePolicy::default(),
        |algorithm, _| {
            if algorithm == registration {
                Some(public_key.to_vec())
            } else {
                algorithm_mismatch.set(true);
                None
            }
        },
    );
    if algorithm_mismatch.get() {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::DeviceKeyAlgorithmMismatch,
        ));
    }
    drop(verified.map_err(|_| MdocEnvelopeError::InvalidDeviceSignature)?);

    Ok(core::mem::take(&mut *expected))
}

/// Extract public key bytes from an ISO mdoc device COSE_Key.
pub fn device_public_key_from_cose_key_cbor(
    device_key_cose_key_cbor: &[u8],
) -> Result<Vec<u8>, MdocEnvelopeError> {
    if let Ok(bytes) = legacy_device_public_key(device_key_cose_key_cbor) {
        return Ok(bytes);
    }
    // Legacy registrations that require a named curve are resolved through
    // the ISO container key inspector, including EdDSA with Ed25519.
    let suite = iso_device_key_suite(device_key_cose_key_cbor)?
        .ok_or_else(iso_device_auth::invalid_device_key)?;
    let mut bytes = iso_device_auth::public_key(suite, device_key_cose_key_cbor)?;
    Ok(std::mem::take(&mut *bytes))
}

fn legacy_device_public_key(encoded: &[u8]) -> Result<Vec<u8>, MdocEnvelopeError> {
    cose_key_from_slice(encoded)
        .and_then(|key| cose_key_to_public_bytes(&key))
        .map_err(|error| {
            MdocEnvelopeError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    iso_device_auth::invalid_device_key().into(),
                ),
            )
        })
}

pub(super) fn iso_device_key_suite(
    encoded: &[u8],
) -> Result<Option<SignatureSuite>, MdocEnvelopeError> {
    let Some(algorithm) = curve_algorithm(encoded)? else {
        return Ok(None);
    };
    iso_device_auth::iso_device_suite(algorithm).map_err(|_| iso_device_auth::invalid_device_key())
}

#[cfg(test)]
#[path = "device_auth_contract_tests.rs"]
mod contract_tests;

#[cfg(test)]
#[path = "device_mac_contract_tests.rs"]
mod device_mac_contract_tests;
