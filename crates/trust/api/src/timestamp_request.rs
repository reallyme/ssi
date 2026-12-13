// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use const_oid::db::rfc5912::{ID_SHA_256, ID_SHA_384, ID_SHA_512};
use der::asn1::{ObjectIdentifier, OctetStringRef, UintRef};
use der::{Encode, Sequence};
use envelopes_x509::MAX_X509_OID_CHARS;
use reallyme_crypto::core::RngOutputKind;
use reallyme_crypto::csprng::SecureRandom;
use reallyme_crypto::sha2::{
    SHA2_256_DIGEST_LENGTH, SHA2_384_DIGEST_LENGTH, SHA2_512_DIGEST_LENGTH,
};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    BuildTimestampRequest, BuildTimestampResult, TimestampImprintAlgorithm,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;
use zeroize::Zeroizing;

const REQUEST_VERSION: u8 = 1;
const NONCE_BYTES: usize = 16;
// Covers the largest SHA-2 imprint, policy OID and positive nonce with DER framing.
const MAX_TIMESTAMP_REQUEST_BYTES: usize = 192;
const SHA256_OID: ObjectIdentifier = ID_SHA_256;
const SHA384_OID: ObjectIdentifier = ID_SHA_384;
const SHA512_OID: ObjectIdentifier = ID_SHA_512;

/// Fixed failure reasons for building an RFC 3161 request.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum TimestampRequestErrorReason {
    /// The imprint algorithm is missing or outside the supported SHA-2 set.
    #[error("unsupported timestamp imprint algorithm")]
    UnsupportedImprintAlgorithm,
    /// The digest length does not match its declared algorithm.
    #[error("invalid timestamp imprint length")]
    InvalidImprint,
    /// The requested TSA policy is missing, oversized, or not a numeric OID.
    #[error("invalid timestamp policy identifier")]
    InvalidPolicy,
    /// A fresh positive nonce could not be generated.
    #[error("timestamp nonce generation failed")]
    RandomnessUnavailable,
    /// The validated request could not be encoded as DER.
    #[error("timestamp request encoding failed")]
    Encoding,
}

/// A failure at the generated request boundary.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error(transparent)]
pub struct TimestampRequestError(#[from] TimestampRequestErrorReason);

impl TimestampRequestError {
    /// Returns the stable failure reason.
    #[must_use]
    pub const fn reason(self) -> TimestampRequestErrorReason {
        self.0
    }
}

#[derive(Sequence)]
struct DigestIdentifier {
    // SHA-2 identifiers are emitted with absent parameters under RFC 5754.
    algorithm: ObjectIdentifier,
}

#[derive(Sequence)]
struct MessageImprint<'a> {
    hash_algorithm: DigestIdentifier,
    hashed_message: &'a OctetStringRef,
}

// RFC 3161 Section 2.4.1. This profile always requests the selected policy,
// includes a nonce, and asks the TSA to return its signing certificate.
#[derive(Sequence)]
struct TimeStampReq<'a> {
    version: u8,
    message_imprint: MessageImprint<'a>,
    req_policy: ObjectIdentifier,
    nonce: UintRef<'a>,
    cert_req: bool,
}

impl From<TimestampRequestError> for IdentityCoreErrorReason {
    fn from(error: TimestampRequestError) -> Self {
        match error.reason() {
            TimestampRequestErrorReason::UnsupportedImprintAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            TimestampRequestErrorReason::InvalidImprint => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_LENGTH
            }
            TimestampRequestErrorReason::InvalidPolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            TimestampRequestErrorReason::RandomnessUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            TimestampRequestErrorReason::Encoding => {
                Self::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED
            }
        }
    }
}

/// Build a DER timestamp request for a precomputed SHA-2 imprint.
///
/// This operation does not need the document bytes. The caller injects a
/// cryptographic random source and retains the nonce for response validation.
/// A request policy identifier records the policy the TSA is asked to use.
pub fn build_timestamp_request(
    request: &BuildTimestampRequest,
    random: &mut dyn SecureRandom,
) -> Result<BuildTimestampResult, TimestampRequestError> {
    use TimestampRequestErrorReason as Reason;

    let (algorithm, digest_bytes) = match request.imprint_algorithm.as_known() {
        Some(TimestampImprintAlgorithm::Sha256) => (SHA256_OID, SHA2_256_DIGEST_LENGTH),
        Some(TimestampImprintAlgorithm::Sha384) => (SHA384_OID, SHA2_384_DIGEST_LENGTH),
        Some(TimestampImprintAlgorithm::Sha512) => (SHA512_OID, SHA2_512_DIGEST_LENGTH),
        _ => return Err(Reason::UnsupportedImprintAlgorithm.into()),
    };
    let imprint = request.message_imprint.as_slice();
    if imprint.len() != digest_bytes {
        return Err(Reason::InvalidImprint.into());
    }
    let policy_oid = request.policy_oid.as_ref();
    if policy_oid.is_empty() || policy_oid.len() > MAX_X509_OID_CHARS {
        return Err(Reason::InvalidPolicy.into());
    }
    let req_policy = ObjectIdentifier::new(policy_oid).map_err(|_| Reason::InvalidPolicy)?;

    let mut nonce = Zeroizing::new([0; NONCE_BYTES]);
    random
        .fill_secure(nonce.as_mut(), RngOutputKind::Generic)
        .map_err(|_| Reason::RandomnessUnavailable)?;
    if nonce.iter().all(|&byte| byte == 0) {
        return Err(Reason::RandomnessUnavailable.into());
    }
    let header_nonce = UintRef::new(nonce.as_ref()).map_err(|_| Reason::Encoding)?;
    let hashed_message = OctetStringRef::new(imprint).map_err(|_| Reason::Encoding)?;
    let mut der_buffer = Zeroizing::new([0; MAX_TIMESTAMP_REQUEST_BYTES]);
    let encoded = TimeStampReq {
        version: REQUEST_VERSION,
        message_imprint: MessageImprint {
            hash_algorithm: DigestIdentifier { algorithm },
            hashed_message,
        },
        req_policy,
        nonce: header_nonce,
        cert_req: true,
    }
    .encode_to_slice(der_buffer.as_mut())
    .map_err(|_| Reason::Encoding)?;

    Ok(BuildTimestampResult::default()
        .with_request_der(encoded.to_vec())
        .with_nonce(nonce.to_vec()))
}

#[cfg(test)]
#[path = "timestamp_request_tests.rs"]
mod tests;
