// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use std::collections::BTreeSet;

use const_oid::db::{
    fips204::{ID_ML_DSA_65, ID_ML_DSA_87},
    rfc5912::{ECDSA_WITH_SHA_256, ID_CE_SUBJECT_ALT_NAME, ID_EXTENSION_REQ},
};
use der::asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, SetOfVec};
use der::{Decode, Encode, Length, Sequence, Tag, ValueOrd};
use reallyme_crypto::{
    core::{
        contract_constants::{
            ml_dsa_65::ML_DSA_65_SIGNATURE_LEN, ml_dsa_87::ML_DSA_87_SIGNATURE_LEN,
            p256::P256_SIGNATURE_DER_MAX_LEN,
        },
        Algorithm,
    },
    dispatch,
    signer::Signer,
};
use reallyme_ssi_proto::generated::proto::identity::trust::x509::v1::{
    CertificateSigningRequestResult, CreateCertificateSigningRequest, RequestedCertificateExtension,
};
use thiserror::Error;
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

use crate::{
    parse_subject_public_key_info_der, validate_x509_name_der, SubjectPublicKeyAlgorithm,
    MAX_X509_EXTENSIONS, MAX_X509_OID_CHARS,
};

const REQUEST_VERSION: u8 = 0;
const MAX_REQUEST_BYTES: usize = 16_384;

/// Stable reasons for rejecting a PKCS #10 request operation.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CertificateRequestErrorReason {
    /// The subject is not one complete DER-encoded X.509 Name.
    #[error("invalid certificate request subject")]
    InvalidSubject,
    /// The subject public key is malformed.
    #[error("invalid certificate request public key")]
    InvalidPublicKey,
    /// The signing algorithm disagrees with the key or is outside the supported set.
    #[error("unsupported certificate request signature algorithm")]
    UnsupportedAlgorithm,
    /// An extension is malformed or repeats an OID in the request.
    #[error("invalid requested certificate extension")]
    InvalidExtension,
    /// A collection or encoding exceeds the request resource policy.
    #[error("certificate request resource limit exceeded")]
    ResourceLimit,
    /// The optional validity preference is empty or unordered.
    #[error("invalid requested certificate validity interval")]
    InvalidValidity,
    /// The subject key provider could not sign the request.
    #[error("certificate request signing failed")]
    SigningFailed,
    /// The proof does not verify against the requested subject public key.
    #[error("certificate request proof of possession failed")]
    InvalidProofOfPossession,
    /// The validated request could not be represented as DER.
    #[error("certificate request encoding failed")]
    Encoding,
}

/// Typed failure from certificate request creation.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error(transparent)]
pub struct CertificateRequestError(#[from] CertificateRequestErrorReason);

impl CertificateRequestError {
    /// Returns the stable failure reason.
    #[must_use]
    pub const fn reason(self) -> CertificateRequestErrorReason {
        self.0
    }
}

impl From<CertificateRequestError> for IdentityCoreErrorReason {
    fn from(error: CertificateRequestError) -> Self {
        match error.reason() {
            CertificateRequestErrorReason::InvalidSubject
            | CertificateRequestErrorReason::InvalidPublicKey
            | CertificateRequestErrorReason::InvalidExtension => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_INVALID_DER
            }
            CertificateRequestErrorReason::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_UNSUPPORTED_ALGORITHM
            }
            CertificateRequestErrorReason::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            CertificateRequestErrorReason::InvalidValidity => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_INVALID_TIME
            }
            CertificateRequestErrorReason::SigningFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_BACKEND_FAILURE
            }
            CertificateRequestErrorReason::InvalidProofOfPossession => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
            CertificateRequestErrorReason::Encoding => {
                Self::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED
            }
        }
    }
}

use CertificateRequestErrorReason as Reason;

// Borrowed RFC 2986 and RFC 5280 projections. The DER library owns tags,
// lengths, canonical SET ordering and BIT STRING encoding.
#[derive(Sequence, ValueOrd)]
struct Attribute<'a> {
    oid: ObjectIdentifier,
    values: SetOfVec<AnyRef<'a>>,
}

#[derive(Sequence)]
struct CertificateRequestInfo<'a> {
    version: u8,
    subject: AnyRef<'a>,
    subject_public_key_info: AnyRef<'a>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    attributes: SetOfVec<Attribute<'a>>,
}

#[derive(Sequence)]
struct CertificateRequestAlgorithm {
    oid: ObjectIdentifier,
}

#[derive(Sequence)]
struct CertificationRequest<'a> {
    info: CertificateRequestInfo<'a>,
    signature_algorithm: CertificateRequestAlgorithm,
    signature: BitStringRef<'a>,
}

#[derive(Sequence)]
struct RequestedExtension<'a> {
    oid: ObjectIdentifier,
    #[asn1(default = "noncritical")]
    critical: bool,
    value: &'a OctetStringRef,
}

const fn noncritical() -> bool {
    false
}

/// Builds a PKCS #10 request using an injected signer for the subject key.
///
/// The generated result contains a proof verified against the supplied SPKI.
/// Enrollment and the issuing authority still evaluate identity, requested
/// extensions and validity under their applicable policy.
pub fn create_certificate_signing_request(
    request: &CreateCertificateSigningRequest,
    signer: &dyn Signer,
) -> Result<CertificateSigningRequestResult, CertificateRequestError> {
    let subject = request.subject_name_der.as_slice();
    let spki = request.subject_public_key_info_der.as_slice();
    if !validate_x509_name_der(subject) {
        return Err(Reason::InvalidSubject.into());
    }
    let parsed_spki =
        parse_subject_public_key_info_der(spki).map_err(|_| Reason::InvalidPublicKey)?;
    if matches!(
        parsed_spki.algorithm,
        SubjectPublicKeyAlgorithm::MlDsa65 | SubjectPublicKeyAlgorithm::MlDsa87
    ) {
        let (_, raw) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki)
            .map_err(|_| Reason::InvalidPublicKey)?;
        if raw.algorithm.parameters.is_some() {
            return Err(Reason::InvalidPublicKey.into());
        }
    }
    let algorithm = signer.alg();
    let (oid, maximum_signature) = signing_algorithm(parsed_spki.algorithm, algorithm)?;
    let validity = request.requested_validity.as_option();
    if validity.is_some_and(|interval| {
        interval.not_before_unix_seconds == 0
            || interval.not_before_unix_seconds >= interval.not_after_unix_seconds
    }) {
        return Err(Reason::InvalidValidity.into());
    }

    let extensions = validate_extensions(&request.extensions)?;
    let mut extension_buffer = Zeroizing::new(vec![0; MAX_REQUEST_BYTES]);
    let mut attributes = SetOfVec::new();
    if !extensions.is_empty() {
        let der = extensions
            .encode_to_slice(extension_buffer.as_mut_slice())
            .map_err(|_| Reason::ResourceLimit)?;
        let extension_value = AnyRef::from_der(der).map_err(|_| Reason::Encoding)?;
        let mut values = SetOfVec::new();
        values
            .insert(extension_value)
            .map_err(|_| Reason::Encoding)?;
        attributes
            .insert(Attribute {
                oid: ID_EXTENSION_REQ,
                values,
            })
            .map_err(|_| Reason::Encoding)?;
    }
    let info = CertificateRequestInfo {
        version: REQUEST_VERSION,
        subject: AnyRef::from_der(subject).map_err(|_| Reason::InvalidSubject)?,
        subject_public_key_info: AnyRef::from_der(spki).map_err(|_| Reason::InvalidPublicKey)?,
        attributes,
    };

    let signature_algorithm = CertificateRequestAlgorithm { oid };
    check_request_capacity(&info, &signature_algorithm, maximum_signature)?;
    let mut signing_buffer = Zeroizing::new(vec![0; MAX_REQUEST_BYTES]);
    let signing_input = info
        .encode_to_slice(signing_buffer.as_mut_slice())
        .map_err(|_| Reason::ResourceLimit)?;
    let signature = Zeroizing::new(
        signer
            .sign(signing_input)
            .map_err(|_| Reason::SigningFailed)?,
    );
    if signature.is_empty() || signature.len() > maximum_signature {
        return Err(Reason::InvalidProofOfPossession.into());
    }
    dispatch::verify(
        algorithm,
        parsed_spki.public_key.as_slice(),
        signing_input,
        signature.as_slice(),
    )
    .map_err(|_| Reason::InvalidProofOfPossession)?;

    let mut request_buffer = Zeroizing::new(vec![0; MAX_REQUEST_BYTES]);
    let response = CertificationRequest {
        info,
        signature_algorithm,
        signature: BitStringRef::from_bytes(&signature).map_err(|_| Reason::Encoding)?,
    }
    .encode_to_slice(request_buffer.as_mut_slice())
    .map_err(|_| Reason::ResourceLimit)?;

    let mut result = CertificateSigningRequestResult::default().with_request_der(response.to_vec());
    result.requested_validity = validity.cloned().into();
    Ok(result)
}

fn signing_algorithm(
    subject: SubjectPublicKeyAlgorithm,
    algorithm: Algorithm,
) -> Result<(ObjectIdentifier, usize), CertificateRequestError> {
    match (subject, algorithm) {
        (SubjectPublicKeyAlgorithm::P256, Algorithm::P256) => {
            Ok((ECDSA_WITH_SHA_256, P256_SIGNATURE_DER_MAX_LEN))
        }
        (SubjectPublicKeyAlgorithm::MlDsa65, Algorithm::MlDsa65) => {
            Ok((ID_ML_DSA_65, ML_DSA_65_SIGNATURE_LEN))
        }
        (SubjectPublicKeyAlgorithm::MlDsa87, Algorithm::MlDsa87) => {
            Ok((ID_ML_DSA_87, ML_DSA_87_SIGNATURE_LEN))
        }
        _ => Err(Reason::UnsupportedAlgorithm.into()),
    }
}

fn check_request_capacity(
    info: &CertificateRequestInfo<'_>,
    algorithm: &CertificateRequestAlgorithm,
    maximum_signature: usize,
) -> Result<(), CertificateRequestError> {
    // Reserve the algorithm's worst-case DER signature before reaching the
    // signer, so a request cannot start a signing operation it cannot return.
    let placeholder = vec![0; maximum_signature];
    let signature = BitStringRef::from_bytes(&placeholder).map_err(|_| Reason::ResourceLimit)?;
    let info_len = info
        .encoded_len()
        .and_then(usize::try_from)
        .map_err(|_| Reason::ResourceLimit)?;
    let algorithm_len = algorithm
        .encoded_len()
        .and_then(usize::try_from)
        .map_err(|_| Reason::ResourceLimit)?;
    let signature_len = signature
        .encoded_len()
        .and_then(usize::try_from)
        .map_err(|_| Reason::ResourceLimit)?;
    let content_length = info_len
        .checked_add(algorithm_len)
        .and_then(|start| start.checked_add(signature_len))
        .ok_or(Reason::ResourceLimit)?;
    let total = Length::try_from(content_length)
        .and_then(|content| content.for_tlv(Tag::Sequence))
        .and_then(usize::try_from)
        .map_err(|_| Reason::ResourceLimit)?;
    if total > MAX_REQUEST_BYTES {
        return Err(Reason::ResourceLimit.into());
    }
    Ok(())
}

fn validate_extensions(
    requests: &[RequestedCertificateExtension],
) -> Result<Vec<RequestedExtension<'_>>, CertificateRequestError> {
    if requests.len() > MAX_X509_EXTENSIONS {
        return Err(Reason::ResourceLimit.into());
    }
    use x509_parser::extensions::SubjectAlternativeName;

    let mut oids = BTreeSet::new();
    let mut encoded = Vec::with_capacity(requests.len());
    let mut total = 0_usize;
    for request in requests {
        let text = request.oid.as_str();
        if text.is_empty() || text.len() > MAX_X509_OID_CHARS {
            return Err(Reason::InvalidExtension.into());
        }
        let oid = ObjectIdentifier::new(text).map_err(|_| Reason::InvalidExtension)?;
        let bytes = request.value_der.as_slice();
        total = total
            .checked_add(bytes.len())
            .filter(|total| *total <= MAX_REQUEST_BYTES)
            .ok_or(Reason::ResourceLimit)?;
        if !oids.insert(oid) || AnyRef::from_der(bytes).is_err() {
            return Err(Reason::InvalidExtension.into());
        }
        if oid == ID_CE_SUBJECT_ALT_NAME {
            let (remaining, names) =
                SubjectAlternativeName::from_der(bytes).map_err(|_| Reason::InvalidExtension)?;
            if !remaining.is_empty() || names.general_names.is_empty() {
                return Err(Reason::InvalidExtension.into());
            }
        }
        let value = OctetStringRef::new(bytes).map_err(|_| Reason::ResourceLimit)?;
        encoded.push(RequestedExtension {
            oid,
            critical: request.critical,
            value,
        });
    }
    Ok(encoded)
}
