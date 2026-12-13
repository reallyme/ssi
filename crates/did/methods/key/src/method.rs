// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::{
    multibase::{base58btc_decode, base58btc_encode},
    multicodec::{lookup_prefix, prefix_for_name},
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;
use zeroize::Zeroizing;

const DID_KEY_PREFIX: &str = "did:key:";
const BASE58BTC_MULTIBASE_PREFIX: char = 'z';
/// Maximum encoded method-specific identifier length accepted before Base58 decoding.
///
/// The largest supported key (compressed P-384, 49 bytes plus a two-byte
/// multicodec header) encodes to at most 70 Base58 characters; the cap bounds
/// the quadratic Base58 decoder on hostile input.
const MAX_METHOD_SPECIFIC_ID_LEN: usize = 128;

/// Public-key multicodecs supported by the did:key specification profile here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidKeyMulticodec {
    /// `secp256k1-pub`, compressed, multicodec `0xe7`.
    Secp256k1,
    /// `x25519-pub`, multicodec `0xec`.
    X25519,
    /// `ed25519-pub`, multicodec `0xed`.
    Ed25519,
    /// `p256-pub`, compressed, multicodec `0x1200`.
    P256,
    /// `p384-pub`, compressed, multicodec `0x1201`.
    P384,
}

impl DidKeyMulticodec {
    const fn codec_name(self) -> &'static str {
        match self {
            DidKeyMulticodec::Secp256k1 => "secp256k1-pub",
            DidKeyMulticodec::X25519 => "x25519-pub",
            DidKeyMulticodec::Ed25519 => "ed25519-pub",
            DidKeyMulticodec::P256 => "p256-pub",
            DidKeyMulticodec::P384 => "p384-pub",
        }
    }

    const fn public_key_len(self) -> usize {
        match self {
            DidKeyMulticodec::Secp256k1 | DidKeyMulticodec::P256 => 33,
            DidKeyMulticodec::X25519 | DidKeyMulticodec::Ed25519 => 32,
            DidKeyMulticodec::P384 => 49,
        }
    }

    fn from_codec_name(name: &str) -> Option<Self> {
        match name {
            "secp256k1-pub" => Some(DidKeyMulticodec::Secp256k1),
            "x25519-pub" => Some(DidKeyMulticodec::X25519),
            "ed25519-pub" => Some(DidKeyMulticodec::Ed25519),
            "p256-pub" => Some(DidKeyMulticodec::P256),
            "p384-pub" => Some(DidKeyMulticodec::P384),
            _ => None,
        }
    }
}

/// Multibase encoding allowed by the published did:key method specification.
///
/// Restricting identifiers to Base58 BTC prevents one public key from having
/// multiple DID aliases with different multibase prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidKeyMultibase {
    /// Multibase Base58 BTC, `z` prefix.
    Base58Btc,
}

/// Audit-safe did:key failure reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidKeyErrorReason {
    /// The DID did not start with `did:key:`.
    InvalidPrefix,
    /// The method-specific identifier was empty.
    EmptyIdentifier,
    /// The multibase prefix is not supported by the did:key ABNF.
    UnsupportedMultibase,
    /// The identifier contained an invalid Base58 BTC character.
    InvalidBase58,
    /// The multicodec prefix was malformed or absent from the shared registry.
    InvalidVarint,
    /// The decoded multicodec is not part of the supported public key profile.
    UnsupportedMulticodec,
    /// The decoded key byte length does not match the multicodec.
    InvalidPublicKeyLength,
    /// The key bytes are not a valid encoding for the selected curve.
    InvalidPublicKey,
    /// The identifier envelope size overflowed.
    ArithmeticOverflow,
    /// The method-specific identifier exceeded the supported length.
    IdentifierTooLong,
}

/// Typed did:key method error.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("invalid did:key method identifier")]
pub struct DidKeyError {
    /// Audit-safe reason for the failure.
    pub reason: DidKeyErrorReason,
    upstream: Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure>,
}

impl DidKeyError {
    /// Constructs a local method rejection without component provenance.
    #[must_use]
    pub const fn new(reason: DidKeyErrorReason) -> Self {
        Self {
            reason,
            upstream: None,
        }
    }
}

impl From<DidKeyErrorReason> for IdentityCoreErrorReason {
    fn from(reason: DidKeyErrorReason) -> Self {
        match reason {
            DidKeyErrorReason::InvalidPrefix => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PREFIX,
            DidKeyErrorReason::EmptyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_EMPTY_IDENTIFIER
            }
            DidKeyErrorReason::UnsupportedMultibase => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_MULTIBASE
            }
            DidKeyErrorReason::InvalidBase58 => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_BASE58,
            DidKeyErrorReason::InvalidVarint => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_VARINT,
            DidKeyErrorReason::UnsupportedMulticodec => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_MULTICODEC
            }
            DidKeyErrorReason::ArithmeticOverflow => {
                Self::IDENTITY_CORE_ERROR_REASON_ARITHMETIC_OVERFLOW
            }
            DidKeyErrorReason::InvalidPublicKeyLength => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PUBLIC_KEY_LENGTH
            }
            DidKeyErrorReason::InvalidPublicKey => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_METHOD_IDENTIFIER
            }
            DidKeyErrorReason::IdentifierTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_METHOD_IDENTIFIER
            }
        }
    }
}

impl From<DidKeyError> for IdentityCoreErrorReason {
    fn from(error: DidKeyError) -> Self {
        error.reason.into()
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;

/// Decoded did:key identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidKeyIdentifier {
    /// Multibase encoding used by the identifier.
    pub multibase: DidKeyMultibase,
    /// Public-key multicodec.
    pub multicodec: DidKeyMulticodec,
    /// Raw public key bytes after the multicodec prefix.
    pub public_key: Vec<u8>,
}

/// Generate a did:key identifier from a public-key multicodec and raw key bytes.
pub fn generate_did_key(
    multicodec: DidKeyMulticodec,
    public_key: &[u8],
    multibase: DidKeyMultibase,
) -> Result<String, DidKeyError> {
    if public_key.len() != multicodec.public_key_len() {
        return Err(DidKeyError::new(DidKeyErrorReason::InvalidPublicKeyLength));
    }
    validate_public_key(multicodec, public_key)?;

    let codec = prefix_for_name(multicodec.codec_name())
        .map_err(|_| DidKeyError::new(DidKeyErrorReason::UnsupportedMulticodec))?;
    let header = codec.prefix();
    let capacity = header
        .len()
        .checked_add(public_key.len())
        .ok_or(DidKeyError::new(DidKeyErrorReason::ArithmeticOverflow))?;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(public_key);

    let encoded = match multibase {
        DidKeyMultibase::Base58Btc => {
            format!(
                "{BASE58BTC_MULTIBASE_PREFIX}{}",
                base58btc_encode(&bytes)
                    .map_err(|_| DidKeyError::new(DidKeyErrorReason::InvalidBase58))?
            )
        }
    };

    Ok(format!("{DID_KEY_PREFIX}{encoded}"))
}

/// Return the primary verification method fragment for a did:key identifier.
pub fn did_key_url(did: &str) -> Result<String, DidKeyError> {
    let method_specific = did
        .strip_prefix(DID_KEY_PREFIX)
        .ok_or(DidKeyError::new(DidKeyErrorReason::InvalidPrefix))?;
    parse_did_key(did)?;
    Ok(format!("{did}#{method_specific}"))
}

/// Validate and decode a did:key identifier.
pub fn parse_did_key(did: &str) -> Result<DidKeyIdentifier, DidKeyError> {
    let method_specific = did
        .strip_prefix(DID_KEY_PREFIX)
        .ok_or(DidKeyError::new(DidKeyErrorReason::InvalidPrefix))?;
    if method_specific.is_empty() {
        return Err(DidKeyError::new(DidKeyErrorReason::EmptyIdentifier));
    }
    if method_specific.len() > MAX_METHOD_SPECIFIC_ID_LEN {
        return Err(DidKeyError::new(DidKeyErrorReason::IdentifierTooLong));
    }

    let mut chars = method_specific.chars();
    let prefix = chars
        .next()
        .ok_or(DidKeyError::new(DidKeyErrorReason::EmptyIdentifier))?;
    let encoded = chars.as_str();
    if encoded.is_empty() {
        return Err(DidKeyError::new(DidKeyErrorReason::EmptyIdentifier));
    }

    let (multibase, decoded) = match prefix {
        BASE58BTC_MULTIBASE_PREFIX => (
            DidKeyMultibase::Base58Btc,
            base58btc_decode(encoded)
                .map_err(|_| DidKeyError::new(DidKeyErrorReason::InvalidBase58))?,
        ),
        _ => return Err(DidKeyError::new(DidKeyErrorReason::UnsupportedMultibase)),
    };

    // Registry lookup accepts only canonical prefixes. Keep the DID method
    // profile here without maintaining another varint parser or codec table.
    let codec =
        lookup_prefix(&decoded).map_err(|_| DidKeyError::new(DidKeyErrorReason::InvalidVarint))?;
    let multicodec = DidKeyMulticodec::from_codec_name(codec.name())
        .ok_or(DidKeyError::new(DidKeyErrorReason::UnsupportedMulticodec))?;
    let public_key = decoded
        .get(codec.prefix_length()..)
        .ok_or(DidKeyError::new(DidKeyErrorReason::InvalidVarint))?;
    if public_key.len() != multicodec.public_key_len() {
        return Err(DidKeyError::new(DidKeyErrorReason::InvalidPublicKeyLength));
    }
    validate_public_key(multicodec, public_key)?;

    Ok(DidKeyIdentifier {
        multibase,
        multicodec,
        public_key: public_key.to_vec(),
    })
}

fn validate_public_key(multicodec: DidKeyMulticodec, public_key: &[u8]) -> Result<(), DidKeyError> {
    use reallyme_crypto::operations::key_encoding::{
        decompress_p256_public_key, decompress_p384_public_key, encode_secp256k1_public_key,
        encode_x25519_public_key,
    };

    let validation = match multicodec {
        DidKeyMulticodec::Secp256k1 => encode_secp256k1_public_key(public_key)
            .map(Zeroizing::new)
            .map(drop),
        DidKeyMulticodec::X25519 => encode_x25519_public_key(public_key)
            .map(Zeroizing::new)
            .map(drop),
        DidKeyMulticodec::Ed25519 => {
            reallyme_crypto::ed25519::assert_public_key(public_key).map(|_validated| ())
        }
        DidKeyMulticodec::P256 => decompress_p256_public_key(public_key)
            .map(Zeroizing::new)
            .map(drop),
        DidKeyMulticodec::P384 => decompress_p384_public_key(public_key)
            .map(Zeroizing::new)
            .map(drop),
    };
    validation
        .map_err(|error| DidKeyError::from_component(error, DidKeyErrorReason::InvalidPublicKey))
}

/// Return true when the DID is a syntactically valid did:key identifier.
pub fn is_valid_did_key(did: &str) -> bool {
    parse_did_key(did).is_ok()
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

impl DidKeyError {
    pub(crate) fn with_upstream(
        reason: DidKeyErrorReason,
        upstream: reallyme_ssi_proto::upstream_failure::UpstreamFailure,
    ) -> Self {
        Self {
            reason,
            upstream: Some(upstream),
        }
    }
    pub(crate) fn from_component(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        reason: DidKeyErrorReason,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::with_upstream(reason, failure.with_context(reason.into())),
            None => Self::new(reason),
        }
    }
}
impl reallyme_ssi_proto::upstream_failure::StackErrorSource for DidKeyError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        self.upstream
    }
}
impl From<DidKeyError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: DidKeyError) -> Self {
        match error.upstream {
            Some(failure) => failure.into(),
            None => IdentityCoreErrorReason::from(error).into(),
        }
    }
}
