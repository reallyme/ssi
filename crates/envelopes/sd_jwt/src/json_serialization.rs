// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_codec::jcs::canonicalize_json_text;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::compact::{validate_disclosure, validate_disclosure_count};
use crate::{
    serialize_sd_jwt_compact, serialize_sd_jwt_kb_compact, SdJwtCompact, SdJwtEnvelopeError,
    SdJwtWithKbCompact,
};

const PAYLOAD_MEMBER: &str = "payload";
const PROTECTED_MEMBER: &str = "protected";
const SIGNATURE_MEMBER: &str = "signature";
const HEADER_MEMBER: &str = "header";
const DISCLOSURES_MEMBER: &str = "disclosures";
const KB_JWT_MEMBER: &str = "kb_jwt";
const SIGNATURES_MEMBER: &str = "signatures";

/// Maximum bytes accepted for a JWS JSON serialized SD-JWT.
pub const MAX_SD_JWT_JSON_BYTES: usize = 3 * 1024 * 1024;

/// Maximum signatures accepted in the general JWS JSON form.
pub const MAX_SD_JWT_JSON_SIGNATURES: usize = 32;

/// SD-JWT JSON entry with or without holder key binding.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub enum SdJwtJsonSerialization {
    /// SD-JWT without a holder key-binding JWT.
    SdJwt(SdJwtCompact),
    /// SD-JWT followed by a holder key-binding JWT.
    SdJwtWithKb(SdJwtWithKbCompact),
}

impl fmt::Debug for SdJwtJsonSerialization {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SdJwtJsonSerialization([REDACTED])")
    }
}

impl SdJwtJsonSerialization {
    /// Issuer signed JWT after validating all caller-supplied inputs.
    pub fn issuer_signed_jwt(&self) -> &str {
        match self {
            SdJwtJsonSerialization::SdJwt(value) => &value.issuer_signed_jwt,
            SdJwtJsonSerialization::SdJwtWithKb(value) => &value.issuer_signed_jwt,
        }
    }

    /// Returns the disclosures in their authenticated serialization order.
    pub fn disclosures(&self) -> &[String] {
        match self {
            SdJwtJsonSerialization::SdJwt(value) => &value.disclosures,
            SdJwtJsonSerialization::SdJwtWithKb(value) => &value.disclosures,
        }
    }

    /// Returns the optional compact holder key-binding JWT.
    pub fn key_binding_jwt(&self) -> Option<&str> {
        match self {
            SdJwtJsonSerialization::SdJwt(_) => None,
            SdJwtJsonSerialization::SdJwtWithKb(value) => Some(&value.key_binding_jwt),
        }
    }

    /// Serializes this value in the canonical compact form.
    pub fn to_compact(&self) -> Result<String, SdJwtEnvelopeError> {
        match self {
            SdJwtJsonSerialization::SdJwt(value) => {
                serialize_sd_jwt_compact(&value.issuer_signed_jwt, &value.disclosures)
            }
            SdJwtJsonSerialization::SdJwtWithKb(value) => serialize_sd_jwt_kb_compact(
                &value.issuer_signed_jwt,
                &value.disclosures,
                &value.key_binding_jwt,
            ),
        }
    }
}

/// Bounded collection decoded from an SD-JWT JSON serialization.
#[derive(PartialEq, Eq)]
pub struct SdJwtJsonSerializationSet {
    /// Validated SD-JWT entries decoded from the JSON serialization.
    pub entries: Vec<SdJwtJsonSerialization>,
}

impl fmt::Debug for SdJwtJsonSerializationSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SdJwtJsonSerializationSet([REDACTED])")
    }
}

/// Parses a bounded SD-JWT JWS JSON serialization.
pub fn parse_sd_jwt_json_serialization(
    input: &str,
) -> Result<SdJwtJsonSerializationSet, SdJwtEnvelopeError> {
    if input.len() > MAX_SD_JWT_JSON_BYTES {
        return Err(SdJwtEnvelopeError::InputTooLarge);
    }
    // RFC 8259 leaves duplicate member handling implementation-defined and
    // `serde_json::Value` keeps the last one. Canonicalizing first rejects
    // duplicates so two parsers can never disagree on which member was signed.
    let canonical = Zeroizing::new(
        canonicalize_json_text(input).map_err(|_| SdJwtEnvelopeError::InvalidJsonSerialization)?,
    );
    let value = crate::sensitive::JsonOwner::parse(canonical.as_bytes())
        .map_err(|_| SdJwtEnvelopeError::Serialization)?;
    let object = value
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let general = object.contains_key(SIGNATURES_MEMBER);
    let allowed_root = if general {
        [PAYLOAD_MEMBER, SIGNATURES_MEMBER].as_slice()
    } else {
        [
            PAYLOAD_MEMBER,
            PROTECTED_MEMBER,
            SIGNATURE_MEMBER,
            HEADER_MEMBER,
        ]
        .as_slice()
    };
    if object
        .keys()
        .any(|key| !allowed_root.contains(&key.as_str()))
    {
        return Err(SdJwtEnvelopeError::InvalidJsonSerialization);
    }

    let payload = object
        .get(PAYLOAD_MEMBER)
        .and_then(Value::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let payload = Zeroizing::new(clean_compact_string(payload)?);

    if let Some(signatures) = object.get(SIGNATURES_MEMBER) {
        let signatures = signatures
            .as_array()
            .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
        if signatures.is_empty() {
            return Err(SdJwtEnvelopeError::InvalidJsonSerialization);
        }
        if signatures.len() > MAX_SD_JWT_JSON_SIGNATURES {
            return Err(SdJwtEnvelopeError::TooManySignatures);
        }

        let mut entries = Vec::with_capacity(signatures.len());
        for (index, signature) in signatures.iter().enumerate() {
            entries.push(parse_signature_entry(&payload, signature, index == 0)?);
        }
        return Ok(SdJwtJsonSerializationSet { entries });
    }

    Ok(SdJwtJsonSerializationSet {
        entries: vec![parse_signature_entry(&payload, &value, true)?],
    })
}

fn parse_signature_entry(
    payload: &str,
    signature_entry: &Value,
    allow_sd_header: bool,
) -> Result<SdJwtJsonSerialization, SdJwtEnvelopeError> {
    let object = signature_entry
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    if object.keys().any(|key| {
        ![
            PAYLOAD_MEMBER,
            PROTECTED_MEMBER,
            SIGNATURE_MEMBER,
            HEADER_MEMBER,
        ]
        .contains(&key.as_str())
    }) {
        return Err(SdJwtEnvelopeError::InvalidJsonSerialization);
    }
    let protected = object
        .get(PROTECTED_MEMBER)
        .and_then(Value::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let signature = object
        .get(SIGNATURE_MEMBER)
        .and_then(Value::as_str)
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let protected = Zeroizing::new(clean_compact_string(protected)?);
    let signature = Zeroizing::new(clean_compact_string(signature)?);

    let header = object.get(HEADER_MEMBER);
    validate_unprotected_header(header, allow_sd_header)?;
    let mut disclosures = Zeroizing::new(parse_disclosures(header)?);
    let mut issuer_signed_jwt =
        Zeroizing::new(compose_issuer_jwt(&protected, payload, &signature)?);

    match parse_key_binding_jwt(header)? {
        Some(key_binding_jwt) => Ok(SdJwtJsonSerialization::SdJwtWithKb(SdJwtWithKbCompact {
            issuer_signed_jwt: core::mem::take(&mut *issuer_signed_jwt),
            disclosures: core::mem::take(&mut *disclosures),
            key_binding_jwt,
        })),
        None => Ok(SdJwtJsonSerialization::SdJwt(SdJwtCompact {
            issuer_signed_jwt: core::mem::take(&mut *issuer_signed_jwt),
            disclosures: core::mem::take(&mut *disclosures),
        })),
    }
}

fn validate_unprotected_header(
    header: Option<&Value>,
    allow_sd_header: bool,
) -> Result<(), SdJwtEnvelopeError> {
    let Some(header) = header else {
        return Ok(());
    };
    let object = header
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    // RFC 7515 section 4.1.11 requires `crit` to be integrity protected.
    // Accepting it from the unprotected header would let an intermediary alter
    // which extension parameters a verifier believes are mandatory.
    if object.contains_key("crit") {
        return Err(SdJwtEnvelopeError::InvalidJsonSerialization);
    }
    // JWS permits application-defined unprotected parameters such as `kid`.
    // Only the two SD-JWT serialization parameters are position-sensitive:
    // RFC 9901 carries them on the first signature entry so they cannot be
    // repeated with conflicting values on sibling signatures.
    if !allow_sd_header
        && object
            .keys()
            .any(|key| [DISCLOSURES_MEMBER, KB_JWT_MEMBER].contains(&key.as_str()))
    {
        return Err(SdJwtEnvelopeError::InvalidJsonSerialization);
    }
    Ok(())
}

fn parse_disclosures(header: Option<&Value>) -> Result<Vec<String>, SdJwtEnvelopeError> {
    let Some(header) = header else {
        return Ok(Vec::new());
    };
    let object = header
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let Some(disclosures) = object.get(DISCLOSURES_MEMBER) else {
        return Ok(Vec::new());
    };
    let disclosures = disclosures
        .as_array()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    validate_disclosure_count(disclosures.len())?;

    let mut parsed = Zeroizing::new(Vec::with_capacity(disclosures.len()));
    for disclosure in disclosures {
        let disclosure = disclosure
            .as_str()
            .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
        let mut disclosure = Zeroizing::new(clean_compact_string(disclosure)?);
        validate_disclosure(&disclosure)?;
        parsed.push(core::mem::take(&mut *disclosure));
    }

    Ok(core::mem::take(&mut *parsed))
}

fn parse_key_binding_jwt(header: Option<&Value>) -> Result<Option<String>, SdJwtEnvelopeError> {
    let Some(header) = header else {
        return Ok(None);
    };
    let object = header
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let Some(kb_jwt) = object.get(KB_JWT_MEMBER) else {
        return Ok(None);
    };
    let kb_jwt = kb_jwt
        .as_str()
        .ok_or(SdJwtEnvelopeError::InvalidJsonSerialization)?;
    let mut kb_jwt = Zeroizing::new(clean_compact_string(kb_jwt)?);
    crate::frame_compact_jwt::frame_compact_jwt(
        &kb_jwt,
        reallyme_jose::api::contract::JoseJwsTransportCharacterPolicy::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_ASCII_WITHOUT_WHITESPACE,
        SdJwtEnvelopeError::InvalidJsonSerialization,
    )?;

    Ok(Some(core::mem::take(&mut *kb_jwt)))
}

fn compose_issuer_jwt(
    protected: &str,
    payload: &str,
    signature: &str,
) -> Result<String, SdJwtEnvelopeError> {
    use reallyme_jose::api::contract::{
        JoseJwsTransportCharacterPolicy as Characters, JoseJwsTransportComposeBudgets,
        JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
    };
    use reallyme_jose::jws::transport::{
        compose_compact_jws_unauthenticated, ComposeCompactJwsRequest,
    };

    // The enclosing JSON budget bounds all member text. Preserve the exact
    // received bytes, including noncanonical or dotted opaque members; only
    // the later selected verifier can establish JOSE validity.
    // JSON member names, quotes and punctuation exceed the inserted separator
    // bytes, so the enclosing JSON byte bound also bounds the composed result.
    let limit =
        u64::try_from(MAX_SD_JWT_JSON_BYTES).map_err(|_| SdJwtEnvelopeError::InputTooLarge)?;
    let member = || {
        JoseJwsTransportMemberPolicy::default().with_characters(
            Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_ASCII_WITHOUT_WHITESPACE,
        )
    };
    let policy = JoseJwsTransportPolicy::default()
        .with_protected_header(member())
        .with_payload(member())
        .with_signature(member());
    let budgets = JoseJwsTransportComposeBudgets::default()
        .with_max_input_bytes(limit)
        .with_max_output_bytes(limit);
    let composed = compose_compact_jws_unauthenticated(&ComposeCompactJwsRequest {
        protected_header: protected,
        payload,
        signature,
        policy: &policy,
        budgets: &budgets,
    })
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            (SdJwtEnvelopeError::InvalidJsonSerialization).into(),
        ))
    })?;
    // Transfer ownership to the existing public SD-JWT owner, which zeroizes
    // this string on drop; no unguarded copy of encoded claims is introduced.
    let mut compact = composed.into_zeroizing();
    Ok(core::mem::take(&mut *compact))
}

fn clean_compact_string(value: &str) -> Result<String, SdJwtEnvelopeError> {
    // JWS JSON members carry base64url text only. Whitespace is not part of
    // that alphabet, and silently stripping it would let distinct inputs
    // collapse onto the same signed or hashed value.
    if value.is_empty() || !value.is_ascii() || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(SdJwtEnvelopeError::InvalidJsonSerialization);
    }

    Ok(value.to_owned())
}
