// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::multibase::{base58btc_decode, base58btc_encode};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

const DID_EBSI_PREFIX: &str = "did:ebsi:";
const BASE58BTC_MULTIBASE_PREFIX: char = 'z';
const EBSI_V1_VERSION_BYTE: u8 = 0x01;
include!("generated/method_symbols_api.rs");
const EBSI_V1_ENVELOPE_LEN: usize = EBSI_V1_PAYLOAD_LEN + 1;
// Seventeen bytes require at most 24 base58btc digits. Bounding before decode
// prevents an attacker from making the base-conversion workspace grow without limit.
const MAX_EBSI_V1_BASE58_DIGITS: usize = 24;

include!("generated/method_models_api.rs");

impl EbsiDidVersion {
    const fn version_byte(self) -> u8 {
        match self {
            EbsiDidVersion::LegalEntity => EBSI_V1_VERSION_BYTE,
        }
    }

    const fn payload_len(self) -> usize {
        match self {
            EbsiDidVersion::LegalEntity => EBSI_V1_PAYLOAD_LEN,
        }
    }

    const fn from_version_byte(byte: u8) -> Option<Self> {
        match byte {
            EBSI_V1_VERSION_BYTE => Some(EbsiDidVersion::LegalEntity),
            _ => None,
        }
    }
}

impl DidEbsiError {
    pub(crate) const fn new(reason: DidEbsiErrorReason) -> Self {
        Self { reason }
    }
}

impl From<DidEbsiErrorReason> for IdentityCoreErrorReason {
    fn from(reason: DidEbsiErrorReason) -> Self {
        match reason {
            DidEbsiErrorReason::InvalidPrefix => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PREFIX
            }
            DidEbsiErrorReason::EmptyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_EMPTY_IDENTIFIER
            }
            DidEbsiErrorReason::MissingMultibasePrefix => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_MULTIBASE
            }
            DidEbsiErrorReason::InvalidBase58 => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_BASE58
            }
            DidEbsiErrorReason::NonCanonicalEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_CANONICAL_ENCODING_FAILED
            }
            DidEbsiErrorReason::IdentifierTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PAYLOAD_LENGTH
            }
            DidEbsiErrorReason::UnsupportedVersion => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_VERSION
            }
            DidEbsiErrorReason::InvalidPayloadLength => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PAYLOAD_LENGTH
            }
            DidEbsiErrorReason::ArithmeticOverflow => {
                Self::IDENTITY_CORE_ERROR_REASON_ARITHMETIC_OVERFLOW
            }
            DidEbsiErrorReason::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            DidEbsiErrorReason::InvalidKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PUBLIC_JWK
            }
            DidEbsiErrorReason::ProviderUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            DidEbsiErrorReason::UnauthorizedWrite | DidEbsiErrorReason::ProviderUnauthenticated => {
                Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION
            }
            DidEbsiErrorReason::InvalidDocument
            | DidEbsiErrorReason::DocumentIdentifierMismatch
            | DidEbsiErrorReason::DocumentLimitExceeded
            | DidEbsiErrorReason::InvalidVersionSelector
            | DidEbsiErrorReason::HistoricalVersionMismatch
            | DidEbsiErrorReason::ResolutionResultInvalid
            | DidEbsiErrorReason::CapabilityInvocationMissing
            | DidEbsiErrorReason::ProviderFailure
            | DidEbsiErrorReason::InvalidTimeline
            | DidEbsiErrorReason::RollbackDetected
            | DidEbsiErrorReason::InvalidDidUrl => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
        }
    }
}

impl From<DidEbsiError> for IdentityCoreErrorReason {
    fn from(error: DidEbsiError) -> Self {
        error.reason.into()
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;

include!("generated/method_operations_api.rs");

fn generate_did_ebsi_impl(version: EbsiDidVersion, payload: &[u8]) -> Result<String, DidEbsiError> {
    if payload.len() != version.payload_len() {
        return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidPayloadLength));
    }

    let capacity = payload
        .len()
        .checked_add(1)
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::ArithmeticOverflow))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::ArithmeticOverflow))?;
    bytes.push(version.version_byte());
    bytes.extend_from_slice(payload);

    Ok(format!(
        "{DID_EBSI_PREFIX}{BASE58BTC_MULTIBASE_PREFIX}{}",
        base58btc_encode(&bytes)
            .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::InvalidBase58))?
    ))
}

fn parse_did_ebsi_impl(did: &str) -> Result<EbsiDidIdentifier, DidEbsiError> {
    let method_specific = did
        .strip_prefix(DID_EBSI_PREFIX)
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::InvalidPrefix))?;
    if method_specific.is_empty() {
        return Err(DidEbsiError::new(DidEbsiErrorReason::EmptyIdentifier));
    }
    let encoded = method_specific
        .strip_prefix(BASE58BTC_MULTIBASE_PREFIX)
        .ok_or(DidEbsiError::new(
            DidEbsiErrorReason::MissingMultibasePrefix,
        ))?;
    if encoded.is_empty() {
        return Err(DidEbsiError::new(DidEbsiErrorReason::EmptyIdentifier));
    }
    if encoded.len() > MAX_EBSI_V1_BASE58_DIGITS {
        return Err(DidEbsiError::new(DidEbsiErrorReason::IdentifierTooLong));
    }
    // Version 1 starts with byte 0x01, so a leading base58 zero is never part
    // of its canonical representation even if the decoded length later fails.
    if encoded.starts_with('1') {
        return Err(DidEbsiError::new(DidEbsiErrorReason::NonCanonicalEncoding));
    }

    let decoded = base58btc_decode(encoded)
        .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::InvalidBase58))?;
    if decoded.len() != EBSI_V1_ENVELOPE_LEN {
        return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidPayloadLength));
    }
    if base58btc_encode(&decoded)
        .map_err(|_| DidEbsiError::new(DidEbsiErrorReason::InvalidBase58))?
        .as_str()
        != encoded
    {
        return Err(DidEbsiError::new(DidEbsiErrorReason::NonCanonicalEncoding));
    }
    let (version_byte, payload) = decoded
        .split_first()
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::EmptyIdentifier))?;
    let version = EbsiDidVersion::from_version_byte(*version_byte)
        .ok_or(DidEbsiError::new(DidEbsiErrorReason::UnsupportedVersion))?;
    if payload.len() != version.payload_len() {
        return Err(DidEbsiError::new(DidEbsiErrorReason::InvalidPayloadLength));
    }

    Ok(EbsiDidIdentifier {
        version,
        payload: payload.to_vec(),
    })
}

fn is_valid_did_ebsi_impl(did: &str) -> bool {
    parse_did_ebsi(did).is_ok()
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
