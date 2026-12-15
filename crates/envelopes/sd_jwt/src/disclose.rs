// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::dispatch::hash_digest;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::sensitive::{zeroize_json_value, JsonOwner};
use crate::{SdJwtEnvelopeError, SdJwtHashAlgorithm, MAX_SD_JWT_DISCLOSURE_BYTES};
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonValue,
};

const OBJECT_DISCLOSURE_ELEMENTS: usize = 3;
const ARRAY_DISCLOSURE_ELEMENTS: usize = 2;
pub(crate) const SD_CLAIM_NAME: &str = "_sd";
pub(crate) const ARRAY_DIGEST_CLAIM_NAME: &str = "...";
const SD_ALG_CLAIM_NAME: &str = "_sd_alg";

/// Claim shape encoded by an RFC 9901 disclosure.
#[derive(PartialEq)]
#[non_exhaustive]
pub enum DisclosureKind {
    /// Disclosure of a named object property.
    ObjectProperty {
        /// Object member name revealed by this disclosure.
        claim_name: String,
        /// JSON value revealed by this disclosure.
        claim_value: Value,
    },
    /// Disclosure of one array element.
    ArrayElement {
        /// JSON value revealed by this disclosure.
        claim_value: Value,
    },
}

impl fmt::Debug for DisclosureKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DisclosureKind([REDACTED])")
    }
}

impl Zeroize for DisclosureKind {
    fn zeroize(&mut self) {
        match self {
            Self::ObjectProperty {
                claim_name,
                claim_value,
            } => {
                claim_name.zeroize();
                zeroize_json_value(claim_value);
            }
            Self::ArrayElement { claim_value } => zeroize_json_value(claim_value),
        }
    }
}

impl Drop for DisclosureKind {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DisclosureKind {}

/// Validated disclosure together with its exact encoded form and decoded claim.
#[derive(PartialEq)]
pub struct Disclosure {
    encoded: String,
    salt: String,
    kind: DisclosureKind,
}

impl fmt::Debug for Disclosure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Disclosure([REDACTED])")
    }
}

impl Zeroize for Disclosure {
    fn zeroize(&mut self) {
        self.encoded.zeroize();
        self.salt.zeroize();
        self.kind.zeroize();
    }
}

impl Drop for Disclosure {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Disclosure {}

impl Disclosure {
    /// Encoded after validating all caller-supplied inputs.
    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    /// Returns the disclosure salt after successful decoding.
    pub fn salt(&self) -> &str {
        &self.salt
    }

    /// Returns the decoded object-property or array-element claim.
    pub fn kind(&self) -> &DisclosureKind {
        &self.kind
    }

    pub(crate) fn into_kind(mut self) -> DisclosureKind {
        core::mem::replace(
            &mut self.kind,
            DisclosureKind::ArrayElement {
                claim_value: Value::Null,
            },
        )
    }
}

/// Creates an RFC 9901 disclosure for an object property.
pub fn create_object_property_disclosure(
    salt: &str,
    claim_name: &str,
    claim_value: Value,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    // Own the caller's plaintext before the first validation can reject it.
    let mut claim = JsonOwner::new(claim_value);
    validate_object_claim_name(claim_name)?;
    validate_issuance_salt(salt)?;
    let array = LegacyJsonArray::default().with_values(vec![
        LegacyJsonValue::default().with_kind(Kind::StringValue(salt.into())),
        LegacyJsonValue::default().with_kind(Kind::StringValue(claim_name.into())),
        LegacyJsonValue::from_json_value(&claim),
    ]);
    let message = LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    let json = crate::sensitive::serialize_json(&message)?;
    let encoded = bytes_to_base64url(&json);
    Ok(Disclosure {
        encoded,
        salt: salt.to_owned(),
        kind: DisclosureKind::ObjectProperty {
            claim_name: claim_name.to_owned(),
            claim_value: claim.take(),
        },
    })
}

/// Creates an RFC 9901 disclosure for an array element.
pub fn create_array_element_disclosure(
    salt: &str,
    claim_value: Value,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    let mut claim = JsonOwner::new(claim_value);
    validate_issuance_salt(salt)?;
    let array = LegacyJsonArray::default().with_values(vec![
        LegacyJsonValue::default().with_kind(Kind::StringValue(salt.into())),
        LegacyJsonValue::from_json_value(&claim),
    ]);
    let message = LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    let json = crate::sensitive::serialize_json(&message)?;
    let encoded = bytes_to_base64url(&json);
    Ok(Disclosure {
        encoded,
        salt: salt.to_owned(),
        kind: DisclosureKind::ArrayElement {
            claim_value: claim.take(),
        },
    })
}

/// Decode disclosure while rejecting malformed, ambiguous, or oversized input.
pub fn decode_disclosure(encoded: &str) -> Result<Disclosure, SdJwtEnvelopeError> {
    if encoded.is_empty() || encoded.len() > MAX_SD_JWT_DISCLOSURE_BYTES || !encoded.is_ascii() {
        return Err(SdJwtEnvelopeError::InvalidDisclosureEncoding);
    }

    let decoded = Zeroizing::new(base64url_to_bytes(encoded)?);
    if decoded.len() > MAX_SD_JWT_DISCLOSURE_BYTES {
        return Err(SdJwtEnvelopeError::InvalidDisclosureEncoding);
    }
    let mut value = crate::sensitive::JsonOwner::parse(&decoded)?;
    let elements = value
        .as_array_mut()
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;

    match elements.len() {
        OBJECT_DISCLOSURE_ELEMENTS => decode_object_property_disclosure(encoded, elements),
        ARRAY_DISCLOSURE_ELEMENTS => decode_array_element_disclosure(encoded, elements),
        _ => Err(SdJwtEnvelopeError::InvalidDisclosureFormat),
    }
}

/// Computes the selected hash over an encoded disclosure for `_sd` comparison.
pub fn digest_disclosure(
    encoded: &str,
    algorithm: SdJwtHashAlgorithm,
) -> Result<String, SdJwtEnvelopeError> {
    if encoded.is_empty() || !encoded.is_ascii() {
        return Err(SdJwtEnvelopeError::InvalidDisclosureEncoding);
    }

    // SD-JWT binds the exact base64url Disclosure spelling. Hashing decoded JSON
    // would incorrectly accept alternate whitespace or Unicode representations.
    let digest = hash_digest(algorithm.dispatch_algorithm(), encoded.as_bytes())?;
    Ok(bytes_to_base64url(&digest))
}

pub(crate) fn validate_object_claim_name(claim_name: &str) -> Result<(), SdJwtEnvelopeError> {
    if claim_name.is_empty()
        || claim_name == SD_CLAIM_NAME
        || claim_name == SD_ALG_CLAIM_NAME
        || claim_name == ARRAY_DIGEST_CLAIM_NAME
    {
        return Err(SdJwtEnvelopeError::InvalidDisclosureClaimName);
    }

    Ok(())
}

// RFC 9901 sections 4.2 and 9.3 specify an opaque string. The recipient
// cannot infer entropy by decoding it as the issuer's own base64url format.
// The disclosure has already passed the byte bound and digest verification
// authenticates the original wire spelling, including any Unicode escapes.
fn validate_received_salt(salt: &str) -> Result<(), SdJwtEnvelopeError> {
    if salt.is_empty() {
        return Err(SdJwtEnvelopeError::InvalidDisclosureFormat);
    }
    Ok(())
}

const MIN_ISSUANCE_SALT_BYTES: usize = 16;
const MAX_ISSUANCE_SALT_BYTES: usize = 64;

fn validate_issuance_salt(salt: &str) -> Result<(), SdJwtEnvelopeError> {
    let decoded = Zeroizing::new(base64url_to_bytes(salt).map_err(|error| {
        SdJwtEnvelopeError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtEnvelopeError::InvalidDisclosureFormat).into(),
        ))
    })?);
    if !(MIN_ISSUANCE_SALT_BYTES..=MAX_ISSUANCE_SALT_BYTES).contains(&decoded.len()) {
        return Err(SdJwtEnvelopeError::InvalidDisclosureFormat);
    }

    Ok(())
}

fn decode_object_property_disclosure(
    encoded: &str,
    elements: &mut Vec<Value>,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    let salt = elements
        .first()
        .and_then(Value::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    let claim_name = elements
        .get(1)
        .and_then(Value::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    validate_object_claim_name(claim_name)?;
    validate_received_salt(salt)?;
    let mut disclosure = Disclosure {
        encoded: encoded.to_owned(),
        salt: String::new(),
        kind: DisclosureKind::ObjectProperty {
            claim_name: String::new(),
            claim_value: Value::Null,
        },
    };
    // The cardinality was checked by decode_disclosure. Extract into a live
    // owner nevertheless, so even a future validation error remains protected.
    let DisclosureKind::ObjectProperty {
        claim_name,
        claim_value,
    } = &mut disclosure.kind
    else {
        return Err(SdJwtEnvelopeError::InvalidDisclosureFormat);
    };
    *claim_value = elements
        .pop()
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    *claim_name = pop_text(elements)?;
    disclosure.salt = pop_text(elements)?;
    Ok(disclosure)
}

fn decode_array_element_disclosure(
    encoded: &str,
    elements: &mut Vec<Value>,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    let salt = elements
        .first()
        .and_then(Value::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    validate_received_salt(salt)?;
    let mut disclosure = Disclosure {
        encoded: encoded.to_owned(),
        salt: String::new(),
        kind: DisclosureKind::ArrayElement {
            claim_value: Value::Null,
        },
    };
    let DisclosureKind::ArrayElement { claim_value } = &mut disclosure.kind else {
        return Err(SdJwtEnvelopeError::InvalidDisclosureFormat);
    };
    *claim_value = elements
        .pop()
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    disclosure.salt = pop_text(elements)?;
    Ok(disclosure)
}

// Keep the extraction fail-closed if this helper gains another caller: the
// containing owner cannot wipe a value after it has been removed from its array.
fn pop_text(elements: &mut Vec<Value>) -> Result<String, SdJwtEnvelopeError> {
    match elements.pop() {
        Some(Value::String(text)) => Ok(text),
        Some(mut value) => {
            zeroize_json_value(&mut value);
            Err(SdJwtEnvelopeError::InvalidDisclosureFormat)
        }
        None => Err(SdJwtEnvelopeError::InvalidDisclosureFormat),
    }
}
