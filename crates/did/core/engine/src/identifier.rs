// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{CoreVerificationMethod, DidCore, UpdatePolicy};
use identity_core_primitives::algorithm_map::alg_to_did_alg_str;
use reallyme_codec::cbor::{CborValue, decode_dag_cbor, encode_dag_cbor};
use reallyme_crypto::sha2::digest_sha2_512;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::error::DidCoreError;

const DID_ME_PREFIX: &str = "did:me:";
const IDENTIFIER_PAYLOAD_LEN: usize = 64;
const MULTIHASH_PREFIX: &[u8; 2] = &[0x13, 0x40];
const IDENTIFIER_TEXT_LEN: usize = 107;

/// Domain-separation tag for deterministic did:me genesis identifiers.
pub const GENESIS_DOMAIN_TAG: &[u8] = b"did:me:v1:genesis-sha512";
/// Fixed wire domain for did:me v1 core attestations.
pub const CORE_SIGNATURE_DOMAIN_TAG: &[u8] = b"did:me:v1:core";
/// Required nonce length for did:me v1 genesis bindings.
pub const GENESIS_NONCE_LEN: usize = 16;

/// Non-secret reason codes for did:me method identifier failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidMeErrorReason {
    /// The DID did not start with the required method prefix.
    InvalidPrefix,
    /// Retained error code for an earlier identifier prefix.
    InvalidHrp,
    /// The method-specific identifier contained characters outside lowercase base32.
    InvalidCharacter,
    /// Retained error code for an earlier identifier checksum.
    InvalidChecksum,
    /// The multihash was malformed or used nonzero padding.
    InvalidData,
    /// The identifier did not have the length required by the SHA-512 format.
    InvalidPayloadLength,
    /// The genesis nonce was missing or did not have the did:me v1 length.
    InvalidGenesisNonce,
    /// A CBOR core value omitted `updatePolicy` or encoded it with the wrong shape.
    InvalidUpdatePolicy,
    /// A CBOR core value omitted `controllerKeys` or encoded them with the wrong shape.
    InvalidControllerKeys,
    /// A CBOR controller key algorithm was not recognized.
    InvalidAlgorithm,
    /// The derived genesis identifier did not match the supplied DID.
    GenesisIdentifierMismatch,
    /// Canonical DAG-CBOR encoding failed.
    CanonicalEncoding,
    /// Retained error code for an earlier identifier length limit.
    IdentifierTooLong,
}

/// Typed did:me method error.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("invalid did:me method identifier")]
pub struct DidMeError {
    /// Audit-safe reason for the failure.
    pub reason: DidMeErrorReason,
}

impl DidMeError {
    pub(super) const fn new(reason: DidMeErrorReason) -> Self {
        Self { reason }
    }
}

impl From<DidMeErrorReason> for IdentityCoreErrorReason {
    fn from(reason: DidMeErrorReason) -> Self {
        match reason {
            DidMeErrorReason::InvalidPrefix => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PREFIX,
            DidMeErrorReason::InvalidHrp
            | DidMeErrorReason::InvalidCharacter
            | DidMeErrorReason::InvalidData => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_METHOD_IDENTIFIER
            }
            DidMeErrorReason::InvalidChecksum => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_CHECKSUM
            }
            DidMeErrorReason::InvalidPayloadLength => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PAYLOAD_LENGTH
            }
            DidMeErrorReason::InvalidGenesisNonce => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_GENESIS_NONCE
            }
            DidMeErrorReason::InvalidUpdatePolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_UPDATE_POLICY
            }
            DidMeErrorReason::InvalidControllerKeys => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_CONTROLLER_KEYS
            }
            DidMeErrorReason::InvalidAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            DidMeErrorReason::GenesisIdentifierMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_GENESIS_IDENTIFIER_MISMATCH
            }
            DidMeErrorReason::CanonicalEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_CANONICAL_ENCODING_FAILED
            }
            DidMeErrorReason::IdentifierTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_METHOD_IDENTIFIER
            }
        }
    }
}

impl From<DidMeError> for IdentityCoreErrorReason {
    fn from(error: DidMeError) -> Self {
        error.reason.into()
    }
}

#[cfg(test)]
#[path = "identifier_proto_error_tests.rs"]
mod proto_error_tests;

/// Decoded did:me method-specific identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidMeIdentifier {
    /// The full SHA-512 genesis commitment.
    pub payload: [u8; IDENTIFIER_PAYLOAD_LEN],
}

/// Build the byte string signed by did:me core attestation keys.
pub fn core_signature_input(core_bytes: &[u8]) -> Result<Vec<u8>, DidCoreError> {
    let capacity = CORE_SIGNATURE_DOMAIN_TAG
        .len()
        .checked_add(1)
        .and_then(|size| size.checked_add(core_bytes.len()))
        .ok_or(DidCoreError::InternalInvariant)?;
    let mut input = Vec::with_capacity(capacity);
    input.extend_from_slice(CORE_SIGNATURE_DOMAIN_TAG);
    input.push(0);
    input.extend_from_slice(core_bytes);
    Ok(input)
}

/// Reject genesis update policies that could never be satisfied.
fn validate_genesis_update_policy(update_policy: &UpdatePolicy) -> Result<(), DidMeError> {
    match update_policy.threshold {
        None => Ok(()),
        Some(threshold) => {
            let threshold = usize::try_from(threshold)
                .map_err(|_| DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy))?;
            if threshold == 0 || threshold > update_policy.allowed_verification_methods.len() {
                Err(DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy))
            } else {
                Ok(())
            }
        }
    }
}

/// Encode a self-controlled genesis with empty key relationships and services.
pub fn genesis_binding_cbor(
    nonce: &[u8],
    update_policy: &UpdatePolicy,
    controller_keys: &[CoreVerificationMethod],
) -> Result<Vec<u8>, DidMeError> {
    if nonce.len() != GENESIS_NONCE_LEN {
        return Err(DidMeError::new(DidMeErrorReason::InvalidGenesisNonce));
    }

    let mut sorted_controller_keys = controller_keys.to_vec();
    sorted_controller_keys.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));

    let value = CborValue::Map(vec![
        ("nonce".into(), CborValue::Bytes(nonce.to_vec())),
        ("updatePolicy".into(), update_policy_to_cbor(update_policy)?),
        ("authenticationKeys".into(), CborValue::Array(Vec::new())),
        ("assertionKeys".into(), CborValue::Array(Vec::new())),
        ("keyAgreementKeys".into(), CborValue::Array(Vec::new())),
        ("services".into(), CborValue::Array(Vec::new())),
        (
            "controllerKeys".into(),
            CborValue::Array(
                sorted_controller_keys
                    .iter()
                    .map(core_key_to_cbor)
                    .collect(),
            ),
        ),
    ]);

    encode_dag_cbor(&value).map_err(|_| DidMeError::new(DidMeErrorReason::CanonicalEncoding))
}

/// Derive the full SHA-512 did:me identifier payload from a canonical GenesisBinding.
pub fn derive_identifier_payload(
    binding_cbor: &[u8],
) -> Result<[u8; IDENTIFIER_PAYLOAD_LEN], DidMeError> {
    let capacity = GENESIS_DOMAIN_TAG
        .len()
        .checked_add(1)
        .and_then(|size| size.checked_add(binding_cbor.len()))
        .ok_or(DidMeError::new(DidMeErrorReason::CanonicalEncoding))?;
    let mut input = Zeroizing::new(Vec::with_capacity(capacity));
    input.extend_from_slice(GENESIS_DOMAIN_TAG);
    input.push(0);
    input.extend_from_slice(binding_cbor);
    Ok(digest_sha2_512(&input).into_bytes())
}

/// Derive a self-controlled DID with empty key relationships and services.
pub fn generate_did_me(
    nonce: &[u8],
    update_policy: &UpdatePolicy,
    controller_keys: &[CoreVerificationMethod],
) -> Result<String, DidMeError> {
    validate_genesis_update_policy(update_policy)?;
    let binding = Zeroizing::new(genesis_binding_cbor(nonce, update_policy, controller_keys)?);
    identifier_from_binding(&binding)
}

fn identifier_from_binding(binding: &[u8]) -> Result<String, DidMeError> {
    let payload = derive_identifier_payload(binding)?;
    let mut multihash = [0; 66];
    multihash[..2].copy_from_slice(MULTIHASH_PREFIX);
    multihash[2..].copy_from_slice(&payload);
    Ok([DID_ME_PREFIX, &crate::hashing::base32_multibase(&multihash)].concat())
}

/// Reproduce the exact genesis binding from a decoded sequence-one core.
pub fn genesis_binding_from_core(core: &CborValue) -> Result<Vec<u8>, DidMeError> {
    let invalid = || DidMeError::new(DidMeErrorReason::CanonicalEncoding);
    let nonce = match map_get(core, "nonce") {
        Some(value @ CborValue::Bytes(nonce)) if nonce.len() == GENESIS_NONCE_LEN => value,
        _ => return Err(DidMeError::new(DidMeErrorReason::InvalidGenesisNonce)),
    };
    if !matches!(map_get(core, "sequence"), Some(CborValue::Int(1)))
        || map_get(core, "prev").is_some()
    {
        return Err(invalid());
    }
    let update_policy = parse_update_policy(core)?;
    validate_genesis_update_policy(&update_policy)?;
    validate_committed_controller_keys(core)?;
    let id = map_get_string(core, "id").ok_or_else(invalid)?;
    let controller = map_get(core, "controller").ok_or_else(invalid)?;
    let mut fields = vec![
        ("nonce", nonce),
        (
            "updatePolicy",
            map_get(core, "updatePolicy").ok_or_else(invalid)?,
        ),
        (
            "controllerKeys",
            map_get(core, "controllerKeys").ok_or_else(invalid)?,
        ),
    ];
    for name in [
        "authenticationKeys",
        "assertionKeys",
        "keyAgreementKeys",
        "services",
    ] {
        let value = map_get(core, name).ok_or_else(invalid)?;
        if !matches!(value, CborValue::Array(_)) {
            return Err(invalid());
        }
        fields.push((name, value));
    }
    match controller {
        CborValue::String(controlling_did) if controlling_did == id => {}
        CborValue::String(_) => fields.push(("controller", controller)),
        // SSI's projection-bound format represents singleton controllers as an
        // array. Normalise them to the same commitment as public v1 creation.
        CborValue::Array(controllers) if map_get(core, "projectionHash").is_some() => {
            match controllers.as_slice() {
                [CborValue::String(controlling_did)] if controlling_did == id => {}
                [single @ CborValue::String(_)] => fields.push(("controller", single)),
                [_, _, ..] => fields.push(("controller", controller)),
                _ => return Err(invalid()),
            }
        }
        CborValue::Array(controllers) if !controllers.is_empty() => {
            fields.push(("controller", controller))
        }
        _ => return Err(invalid()),
    }
    let binding = fields
        .into_iter()
        .map(|(name, value)| {
            // Codec values own their buffers. Re-encode each selected field so
            // its exact shape, including all committed arrays, is carried over.
            let encoded = Zeroizing::new(encode_dag_cbor(value).map_err(|_| invalid())?);
            let owned = decode_dag_cbor(&encoded).map_err(|_| invalid())?;
            Ok((name.to_owned(), owned))
        })
        .collect::<Result<Vec<_>, DidMeError>>()?;
    encode_dag_cbor(&CborValue::Map(binding)).map_err(|_| invalid())
}

/// Derive a public v1 DID from a sequence-one core's committed fields.
pub fn genesis_identifier_for_core(core: &DidCore) -> Result<String, DidMeError> {
    let state = crate::canonical::did_core_to_cbor(core, crate::core::CoreFormat::PublicV1)
        .map_err(|_| DidMeError::new(DidMeErrorReason::CanonicalEncoding))?;
    let binding = Zeroizing::new(genesis_binding_from_core(&state)?);
    identifier_from_binding(&binding)
}

/// Verify a did:me DID against a decoded genesis core CBOR value.
pub fn verify_genesis_core_identifier(did: &str, core: &CborValue) -> Result<(), DidMeError> {
    if map_get_string(core, "id") != Some(did) {
        return Err(DidMeError::new(DidMeErrorReason::GenesisIdentifierMismatch));
    }
    let binding = Zeroizing::new(genesis_binding_from_core(core)?);
    let expected = identifier_from_binding(&binding)?;
    if expected == did {
        Ok(())
    } else {
        Err(DidMeError::new(DidMeErrorReason::GenesisIdentifierMismatch))
    }
}

/// Validate and decode a did:me identifier.
pub fn parse_did_me(did: &str) -> Result<DidMeIdentifier, DidMeError> {
    let method_specific = did
        .strip_prefix(DID_ME_PREFIX)
        .ok_or(DidMeError::new(DidMeErrorReason::InvalidPrefix))?;
    if method_specific.len() != IDENTIFIER_TEXT_LEN {
        return Err(DidMeError::new(DidMeErrorReason::InvalidPayloadLength));
    }
    let encoded = method_specific
        .strip_prefix('b')
        .ok_or(DidMeError::new(DidMeErrorReason::InvalidData))?;
    if !encoded
        .bytes()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
    {
        return Err(DidMeError::new(DidMeErrorReason::InvalidCharacter));
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(encoded.to_ascii_uppercase().as_bytes())
        .map_err(|_| DidMeError::new(DidMeErrorReason::InvalidData))?;
    let payload = bytes
        .strip_prefix(MULTIHASH_PREFIX)
        .and_then(|digest| digest.try_into().ok())
        .ok_or(DidMeError::new(DidMeErrorReason::InvalidData))?;
    Ok(DidMeIdentifier { payload })
}

/// Return true when a DID is a syntactically valid did:me v1 identifier.
pub fn is_valid_did_me(did: &str) -> bool {
    parse_did_me(did).is_ok()
}

fn update_policy_to_cbor(p: &UpdatePolicy) -> Result<CborValue, DidMeError> {
    let mut entries = vec![(
        "allowedVerificationMethods".into(),
        CborValue::Array(
            p.allowed_verification_methods
                .iter()
                .cloned()
                .map(CborValue::String)
                .collect(),
        ),
    )];

    if let Some(threshold) = p.threshold {
        let threshold = i64::try_from(threshold)
            .map_err(|_| DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy))?;
        entries.push(("threshold".into(), CborValue::Int(threshold)));
    }

    Ok(CborValue::Map(entries))
}

fn core_key_to_cbor(vm: &CoreVerificationMethod) -> CborValue {
    CborValue::Map(vec![
        ("id".into(), CborValue::String(vm.id.clone())),
        ("type".into(), CborValue::String(vm.vm_type.clone())),
        (
            "algorithm".into(),
            CborValue::String(alg_to_did_alg_str(vm.algorithm).into()),
        ),
        (
            "publicKeyMultibase".into(),
            CborValue::String(vm.public_key_multibase.clone()),
        ),
    ])
}

fn parse_update_policy(core: &CborValue) -> Result<UpdatePolicy, DidMeError> {
    let policy = map_get(core, "updatePolicy")
        .ok_or(DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy))?;

    let allowed = match map_get(policy, "allowedVerificationMethods") {
        Some(CborValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    CborValue::String(value) => out.push(value.clone()),
                    _ => return Err(DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy)),
                }
            }
            out
        }
        _ => return Err(DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy)),
    };

    let threshold = match map_get(policy, "threshold") {
        Some(CborValue::Int(value)) if *value > 0 => Some(
            u64::try_from(*value)
                .map_err(|_| DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy))?,
        ),
        Some(_) => return Err(DidMeError::new(DidMeErrorReason::InvalidUpdatePolicy)),
        None => None,
    };

    Ok(UpdatePolicy {
        allowed_verification_methods: allowed,
        threshold,
    })
}

fn validate_committed_controller_keys(core: &CborValue) -> Result<(), DidMeError> {
    let invalid = || DidMeError::new(DidMeErrorReason::InvalidControllerKeys);
    let Some(CborValue::Array(keys)) = map_get(core, "controllerKeys") else {
        return Err(invalid());
    };
    if keys.is_empty() {
        return Err(invalid());
    }
    let mut previous = None;
    for key in keys {
        let id = map_get_string(key, "id").ok_or_else(invalid)?;
        if !matches!(key, CborValue::Map(fields) if fields.len() == 4)
            || map_get_string(key, "type") != Some("Multikey")
            || map_get_string(key, "algorithm").is_none_or(str::is_empty)
            || map_get_string(key, "publicKeyMultibase").is_none_or(str::is_empty)
            || id.is_empty()
            || previous.is_some_and(|prior: &str| prior.as_bytes() >= id.as_bytes())
        {
            return Err(invalid());
        }
        previous = Some(id);
    }
    Ok(())
}

fn map_get<'a>(core: &'a CborValue, key: &str) -> Option<&'a CborValue> {
    match core {
        CborValue::Map(entries) => entries
            .iter()
            .find_map(|(candidate, value)| if candidate == key { Some(value) } else { None }),
        _ => None,
    }
}

fn map_get_string<'a>(core: &'a CborValue, key: &str) -> Option<&'a str> {
    match map_get(core, key) {
        Some(CborValue::String(value)) => Some(value),
        _ => None,
    }
}
