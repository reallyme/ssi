// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::dispatch::hash_digest;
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

include!("generated/disclose_models_api.rs");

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

include!("generated/disclose_methods_api.rs");

impl Disclosure {
    fn encoded_impl(&self) -> &str {
        &self.encoded
    }

    fn salt_impl(&self) -> &str {
        &self.salt
    }

    fn kind_impl(&self) -> &DisclosureKind {
        &self.kind
    }

    pub(crate) fn into_kind(mut self) -> DisclosureKind {
        core::mem::replace(
            &mut self.kind,
            DisclosureKind::ArrayElement {
                claim_value: LegacyJsonValue::default(),
            },
        )
    }
}

include!("generated/disclose_operations_api.rs");

fn create_object_property_disclosure_impl(
    salt: &str,
    claim_name: &str,
    claim_value: LegacyJsonValue,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    // Own the caller's plaintext before the first validation can reject it.
    let mut claim = JsonOwner::new(claim_value);
    validate_object_claim_name(claim_name)?;
    validate_issuance_salt(salt)?;
    crate::present::validate_claim_graph(&claim, SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    let array = LegacyJsonArray::default().with_values(vec![
        LegacyJsonValue::default().with_kind(Kind::StringValue(salt.into())),
        LegacyJsonValue::default().with_kind(Kind::StringValue(claim_name.into())),
        (*claim).clone(),
    ]);
    let message = LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    let json = identity_core_primitives::encode_json::encode_guarded_json(&message)
        .map_err(|_| SdJwtEnvelopeError::Serialization)?;
    let encoded = bytes_to_base64url(json.as_slice());
    Ok(Disclosure {
        encoded,
        salt: salt.to_owned(),
        kind: DisclosureKind::ObjectProperty {
            claim_name: claim_name.to_owned(),
            claim_value: claim.take(),
        },
    })
}

fn create_array_element_disclosure_impl(
    salt: &str,
    claim_value: LegacyJsonValue,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    let mut claim = JsonOwner::new(claim_value);
    validate_issuance_salt(salt)?;
    crate::present::validate_claim_graph(&claim, SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    let array = LegacyJsonArray::default().with_values(vec![
        LegacyJsonValue::default().with_kind(Kind::StringValue(salt.into())),
        (*claim).clone(),
    ]);
    let message = LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    let json = identity_core_primitives::encode_json::encode_guarded_json(&message)
        .map_err(|_| SdJwtEnvelopeError::Serialization)?;
    let encoded = bytes_to_base64url(json.as_slice());
    Ok(Disclosure {
        encoded,
        salt: salt.to_owned(),
        kind: DisclosureKind::ArrayElement {
            claim_value: claim.take(),
        },
    })
}

fn decode_disclosure_impl(encoded: &str) -> Result<Disclosure, SdJwtEnvelopeError> {
    if encoded.is_empty() || encoded.len() > MAX_SD_JWT_DISCLOSURE_BYTES || !encoded.is_ascii() {
        return Err(SdJwtEnvelopeError::InvalidDisclosureEncoding);
    }

    let decoded = Zeroizing::new(base64url_to_bytes(encoded)?);
    if decoded.len() > MAX_SD_JWT_DISCLOSURE_BYTES {
        return Err(SdJwtEnvelopeError::InvalidDisclosureEncoding);
    }
    // A signed disclosure is independently bounded to 4 KiB. Its framing
    // array adds one level to the disclosed subtree. The reconstruction
    // policy checks combined depth after insertion at the authenticated slot.
    let guarded = buffa::DecodeOptions::new()
        .with_max_message_size(MAX_SD_JWT_DISCLOSURE_BYTES)
        .decode_json_from_slice::<LegacyJsonValue>(&decoded)
        .map_err(|_| SdJwtEnvelopeError::Serialization)?;
    let mut value = JsonOwner::from_generated(guarded);
    let elements = value
        .as_array_mut()
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;

    let mut owned: Vec<_> = core::mem::take(elements).into_iter().collect();
    let elements = &mut owned;
    match elements.len() {
        OBJECT_DISCLOSURE_ELEMENTS => decode_object_property_disclosure(encoded, elements),
        ARRAY_DISCLOSURE_ELEMENTS => decode_array_element_disclosure(encoded, elements),
        _ => Err(SdJwtEnvelopeError::InvalidDisclosureFormat),
    }
}

fn digest_disclosure_impl(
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
    elements: &mut Vec<LegacyJsonValue>,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    let salt = elements
        .first()
        .and_then(LegacyJsonValue::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    let claim_name = elements
        .get(1)
        .and_then(LegacyJsonValue::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    validate_object_claim_name(claim_name)?;
    validate_received_salt(salt)?;
    let mut disclosure = Disclosure {
        encoded: encoded.to_owned(),
        salt: String::new(),
        kind: DisclosureKind::ObjectProperty {
            claim_name: String::new(),
            claim_value: LegacyJsonValue::default(),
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
    elements: &mut Vec<LegacyJsonValue>,
) -> Result<Disclosure, SdJwtEnvelopeError> {
    let salt = elements
        .first()
        .and_then(LegacyJsonValue::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    validate_received_salt(salt)?;
    let mut disclosure = Disclosure {
        encoded: encoded.to_owned(),
        salt: String::new(),
        kind: DisclosureKind::ArrayElement {
            claim_value: LegacyJsonValue::default(),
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

fn pop_text(elements: &mut Vec<LegacyJsonValue>) -> Result<String, SdJwtEnvelopeError> {
    let element = elements
        .pop()
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)?;
    element
        .as_str()
        .map(str::to_owned)
        .ok_or(SdJwtEnvelopeError::InvalidDisclosureFormat)
}
