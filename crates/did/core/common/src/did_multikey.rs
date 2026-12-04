// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{alg_str_to_alg, lookup_by_algorithm, Algorithm};
use reallyme_codec::multibase::{base58btc_decode, bytes_to_multibase58btc};
use reallyme_codec::multikey::{parse_multikey, ParsedMultikey};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use zeroize::Zeroizing;

// did:me v1 pins these canonical varint encodings of 0x1220 and 0x1228,
// independent of the upstream multicodec registry's draft status.
const SLH_SHA2_128S_PREFIX: [u8; 2] = [0xa0, 0x24];
const SLH_SHA2_256S_PREFIX: [u8; 2] = [0xa8, 0x24];
const MAX_SLH_MULTIKEY_TEXT_BYTES: usize = 92;
const BASE58BTC_PREFIX: char = 'z';

/// A DID verification method did not contain a valid Multikey for its algorithm.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DidMultikeyError {
    /// The Multikey cannot be decoded as the declared verification method algorithm.
    #[error("invalid did:me Multikey")]
    InvalidKey,
    /// The bounded key buffer could not be allocated.
    #[error("did:me Multikey allocation failed")]
    AllocationFailed,
}

impl From<DidMultikeyError> for IdentityCoreErrorReason {
    fn from(error: DidMultikeyError) -> Self {
        match error {
            DidMultikeyError::InvalidKey => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_VERIFICATION_METHOD
            }
            DidMultikeyError::AllocationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

/// Public key material admitted by the did:me v1 Multikey rules.
pub struct DidMultikey(KeyMaterial);

enum KeyMaterial {
    Registered(ParsedMultikey),
    PinnedSlh(Zeroizing<Vec<u8>>),
}

impl DidMultikey {
    /// Borrow the decoded public key without its multicodec prefix.
    pub fn public_key(&self) -> &[u8] {
        match &self.0 {
            KeyMaterial::Registered(key) => key.public_key(),
            KeyMaterial::PinnedSlh(bytes) => bytes,
        }
    }
}

fn slh_prefix(algorithm: Algorithm) -> Option<&'static [u8; 2]> {
    match algorithm {
        Algorithm::SlhDsaSha2_128s => Some(&SLH_SHA2_128S_PREFIX),
        Algorithm::SlhDsaSha2_256s => Some(&SLH_SHA2_256S_PREFIX),
        _ => None,
    }
}

/// Decode using Codec and require that the wire prefix identifies the declared key type.
pub fn decode_did_multikey(
    algorithm: Algorithm,
    multikey: &str,
) -> Result<DidMultikey, DidMultikeyError> {
    use DidMultikeyError::InvalidKey;
    let spec = lookup_by_algorithm(algorithm).ok_or(InvalidKey)?;
    if slh_prefix(algorithm).is_some() {
        let (actual, key) = decode_slh_did_multikey(multikey)?;
        if actual != algorithm {
            return Err(InvalidKey);
        }
        return Ok(key);
    }
    let parsed = parse_multikey(multikey).map_err(|_| InvalidKey)?;
    if parsed.codec_name() != spec.multicodec_name
        || alg_str_to_alg(parsed.algorithm_name()) != Ok(algorithm)
    {
        return Err(InvalidKey);
    }
    Ok(DidMultikey(KeyMaterial::Registered(parsed)))
}

/// Identify and decode a did:me v1 SLH-DSA key from its pinned Multikey prefix.
pub fn decode_slh_did_multikey(
    multikey: &str,
) -> Result<(Algorithm, DidMultikey), DidMultikeyError> {
    use DidMultikeyError::{AllocationFailed, InvalidKey};
    if multikey.len() > MAX_SLH_MULTIKEY_TEXT_BYTES {
        return Err(InvalidKey);
    }
    let encoded = multikey.strip_prefix(BASE58BTC_PREFIX).ok_or(InvalidKey)?;
    let bytes = Zeroizing::new(base58btc_decode(encoded).map_err(|_| InvalidKey)?);
    let (algorithm, public_key) = if let Some(key) = bytes.strip_prefix(&SLH_SHA2_128S_PREFIX) {
        (Algorithm::SlhDsaSha2_128s, key)
    } else if let Some(key) = bytes.strip_prefix(&SLH_SHA2_256S_PREFIX) {
        (Algorithm::SlhDsaSha2_256s, key)
    } else {
        return Err(InvalidKey);
    };
    let spec = lookup_by_algorithm(algorithm).ok_or(InvalidKey)?;
    if public_key.len() != spec.public_key_len {
        return Err(InvalidKey);
    }
    let mut key = Zeroizing::new(Vec::new());
    key.try_reserve_exact(public_key.len())
        .map_err(|_| AllocationFailed)?;
    key.extend_from_slice(public_key);
    Ok((algorithm, DidMultikey(KeyMaterial::PinnedSlh(key))))
}

/// Encode a did:me v1 SLH-DSA key using its pinned prefix and Codec's base58btc.
pub fn encode_slh_did_multikey(
    algorithm: Algorithm,
    public_key: &[u8],
) -> Result<String, DidMultikeyError> {
    use DidMultikeyError::{AllocationFailed, InvalidKey};
    let prefix = slh_prefix(algorithm).ok_or(InvalidKey)?;
    let spec = lookup_by_algorithm(algorithm).ok_or(InvalidKey)?;
    if public_key.len() != spec.public_key_len {
        return Err(InvalidKey);
    }
    let capacity = prefix
        .len()
        .checked_add(public_key.len())
        .ok_or(InvalidKey)?;
    let mut prefixed = Zeroizing::new(Vec::new());
    prefixed
        .try_reserve_exact(capacity)
        .map_err(|_| AllocationFailed)?;
    prefixed.extend_from_slice(prefix);
    prefixed.extend_from_slice(public_key);
    bytes_to_multibase58btc(&prefixed).map_err(|_| InvalidKey)
}
