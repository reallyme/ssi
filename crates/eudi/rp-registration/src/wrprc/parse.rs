// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_ssi_proto::generated::legacy_registration::LegacyWrprcSemanticClaims;
use reallyme_ssi_proto::GuardedBytes;
use reallyme_ssi_proto::GuardedJsonString;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    ParsedRegistrationCertificate, RegisteredCredentialFormat, RegistrationCertificatePolicy,
    SignedLocalizedText, ETSI_TS_119_475_WRPRC_POLICY_OID,
};
use crate::json::{canonical_json, deserialize_strict, encode_json, StrictValue};
use crate::{
    ArtifactDigest, BoundedText, CredentialRequest, RegistrationError, RegistrationErrorReason,
    WrpEntitlement,
};

const MAX_WRPRC_VALIDITY_SECONDS: u64 = 31_622_400;
const MAX_REGISTERED_TEXTS: usize = 128;

#[cfg(test)]
#[path = "digest_tests.rs"]
mod digest_tests;

#[cfg(test)]
#[path = "parse_cleanup_tests.rs"]
mod parse_cleanup_tests;

/// Parses strict TS 119 475 WRPRC JWT payload claims without authenticating
/// them or evaluating them against a clock.
pub fn parse_registration_certificate(
    payload: &[u8],
) -> Result<ParsedRegistrationCertificate, RegistrationError> {
    let raw: RawWrprc = deserialize_strict(payload)?;
    parse_raw_claims(raw, payload)
}

/// Parses a CWT claims set already projected onto JWT claim names.
///
/// `signed_payload` is the exact CBOR payload whose digest the parsed claims
/// retain; `claims` must be its strict decoding.
#[cfg(any(feature = "native", feature = "wasm"))]
pub(super) fn parse_registration_certificate_claims(
    claims: &StrictValue,
    signed_payload: &[u8],
) -> Result<ParsedRegistrationCertificate, RegistrationError> {
    let encoded = encode_json(claims)?;
    let raw: RawWrprc = serde_json::from_slice(&encoded)
        .map_err(|_error| RegistrationError::from_reason(RegistrationErrorReason::InvalidField))?;
    parse_raw_claims(raw, signed_payload)
}

fn parse_raw_claims(
    mut raw: RawWrprc,
    payload: &[u8],
) -> Result<ParsedRegistrationCertificate, RegistrationError> {
    if raw.iat == 0 || raw.exp <= raw.iat {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidValidityInterval,
        ));
    }
    let duration = raw.exp.checked_sub(raw.iat).ok_or_else(|| {
        RegistrationError::from_reason(RegistrationErrorReason::InvalidValidityInterval)
    })?;
    if duration > MAX_WRPRC_VALIDITY_SECONDS {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidValidityInterval,
        ));
    }
    let registry_uri = canonical_uri(&raw.registry_uri)?;
    let status_uri = canonical_uri(&raw.status.status_list.uri)?;
    let certificate_policy_uri = canonical_uri(&raw.certificate_policy)?;
    let _name = BoundedText::try_new(&raw.name)?;
    let _country = BoundedText::try_new(&raw.country)?;
    for value in [
        raw.sub_ln.as_deref(),
        raw.given_name.as_deref(),
        raw.family_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let _ = BoundedText::try_new(value)?;
    }
    validate_collection_value(&raw.purpose)?;
    let purpose = parse_localized_texts(&raw.purpose)?;
    let service_description = parse_localized_texts(&raw.srv_description)?;
    let privacy_policy_uris = parse_privacy_policy_uris(&raw.privacy_policy)?;
    let intended_use_id = raw
        .intended_use_id
        .as_deref()
        .map(BoundedText::try_new)
        .transpose()?;
    if raw.credentials.is_empty() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    }
    let certificate_policy = validate_policy_identifiers(&raw.policy_id)?;
    let entitlements = validate_wrprc_entitlements(&raw.entitlements)?;
    let provides_attestations_required = entitlements
        .iter()
        .copied()
        .any(WrpEntitlement::provides_wallet_attestations);
    if let Some(value) = raw.provides_attestations.as_ref() {
        validate_collection_value(value)?;
    }
    if provides_attestations_required != raw.provides_attestations.is_some() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::SemanticBindingMismatch,
        ));
    }
    let semantic = semantic_claims_projection(&raw)?;
    let canonical_semantic = Zeroizing::new(canonical_json(&semantic)?);
    let semantic_content_digest = ArtifactDigest::of(&canonical_semantic);
    let registered_credentials = core::mem::take(&mut raw.credentials)
        .into_iter()
        .map(|mut credential| {
            CredentialRequest::try_new(
                core::mem::take(&mut credential.format),
                core::mem::take(&mut credential.meta),
                core::mem::take(&mut credential.claims)
                    .into_iter()
                    .map(|mut claim| core::mem::take(&mut claim.path))
                    .collect(),
            )
        })
        .collect::<Result<Vec<_>, RegistrationError>>()?;
    let registered_credential_formats = registered_credentials
        .iter()
        .map(|credential| match credential.format() {
            "dc+sd-jwt" => Ok(RegisteredCredentialFormat::DcSdJwt),
            "mso_mdoc" => Ok(RegisteredCredentialFormat::MsoMdoc),
            _ => Err(RegistrationError::from_reason(
                RegistrationErrorReason::UnsupportedProfile,
            )),
        })
        .collect::<Result<Vec<_>, RegistrationError>>()?;
    if raw.intermediary.is_some() && raw.act.is_some() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::SemanticBindingMismatch,
        ));
    }
    let intermediary_id = raw
        .intermediary
        .as_ref()
        .or(raw.act.as_ref())
        .map(|value| {
            let _name = BoundedText::try_new(&value.name)?;
            BoundedText::try_new(&value.sub)
        })
        .transpose()?;
    Ok(ParsedRegistrationCertificate {
        payload_digest: ArtifactDigest::of(payload),
        relying_party_id: BoundedText::try_new(&raw.sub)?,
        intermediary_id,
        registry_uri: BoundedText::try_new(&registry_uri)?,
        registry_reference_digest: ArtifactDigest::of(registry_uri.as_bytes()),
        status_list_uri: BoundedText::try_new(&status_uri)?,
        status_list_uri_digest: ArtifactDigest::of(status_uri.as_bytes()),
        status_list_index: raw.status.status_list.idx,
        issued_at: raw.iat,
        expires_at: raw.exp,
        certificate_policy,
        certificate_policy_uri_digest: ArtifactDigest::of(certificate_policy_uri.as_bytes()),
        semantic_content_digest,
        intended_use_id,
        purpose,
        service_description,
        privacy_policy_uris,
        registered_credentials,
        registered_credential_formats,
    })
}

/// Binds one or both authenticated WRPRC encodings to the same claims and
/// local issuance receipt.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawWrprc {
    name: GuardedJsonString,
    sub: GuardedJsonString,
    sub_ln: Option<GuardedJsonString>,
    given_name: Option<GuardedJsonString>,
    family_name: Option<GuardedJsonString>,
    country: GuardedJsonString,
    registry_uri: GuardedJsonString,
    srv_description: StrictValue,
    entitlements: StrictValue,
    privacy_policy: StrictValue,
    info_uri: StrictValue,
    support_uri: StrictValue,
    supervisory_authority: StrictValue,
    policy_id: Vec<GuardedJsonString>,
    certificate_policy: GuardedJsonString,
    iat: u64,
    exp: u64,
    status: RawStatus,
    purpose: StrictValue,
    intended_use_id: Option<GuardedJsonString>,
    credentials: Vec<RawWrprcCredential>,
    #[serde(default)]
    provides_attestations: Option<StrictValue>,
    intermediary: Option<RawIntermediary>,
    act: Option<RawIntermediary>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawStatus {
    status_list: RawStatusList,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawStatusList {
    idx: u64,
    uri: GuardedJsonString,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawWrprcCredential {
    format: GuardedJsonString,
    meta: BTreeMap<GuardedJsonString, StrictValue>,
    claims: Vec<RawWrprcClaim>,
}

impl Zeroize for RawWrprcCredential {
    fn zeroize(&mut self) {
        self.format.zeroize();
        for (mut key, mut value) in core::mem::take(&mut self.meta) {
            key.zeroize();
            value.zeroize();
        }
        self.claims.zeroize();
    }
}

impl Drop for RawWrprcCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RawWrprcCredential {}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawWrprcClaim {
    path: GuardedJsonString,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawIntermediary {
    sub: GuardedJsonString,
    name: GuardedJsonString,
}

fn semantic_claims_projection(
    raw: &RawWrprc,
) -> Result<LegacyWrprcSemanticClaims, RegistrationError> {
    let mut wire = LegacyWrprcSemanticClaims::default()
        .with_name(raw.name.clone())
        .with_country(raw.country.clone())
        .with_purpose(encode_external_json(&raw.purpose)?)
        .with_credentials(encode_external_json(&raw.credentials)?)
        .with_certificate_policy(raw.certificate_policy.clone())
        .with_service_description(encode_external_json(&raw.srv_description)?)
        .with_entitlements(encode_external_json(&raw.entitlements)?)
        .with_privacy_policy(encode_external_json(&raw.privacy_policy)?)
        .with_info_uri(encode_external_json(&raw.info_uri)?)
        .with_support_uri(encode_external_json(&raw.support_uri)?)
        .with_supervisory_authority(encode_external_json(&raw.supervisory_authority)?);
    wire.policy_id = raw.policy_id.iter().cloned().collect();
    wire.subject_legal_name = raw.sub_ln.clone();
    wire.subject_given_name = raw.given_name.clone();
    wire.subject_family_name = raw.family_name.clone();
    wire.intended_use_id = raw.intended_use_id.clone();
    wire.provides_attestations = raw
        .provides_attestations
        .as_ref()
        .map(encode_external_json)
        .transpose()?;
    wire.intermediary = raw
        .intermediary
        .as_ref()
        .or(raw.act.as_ref())
        .map(encode_external_json)
        .transpose()?;
    Ok(wire)
}

fn encode_external_json<T: Serialize + ?Sized>(
    value: &T,
) -> Result<GuardedBytes, RegistrationError> {
    let mut encoded = encode_json(value)?;
    Ok(core::mem::take(&mut *encoded).into())
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawSignedLocalizedText {
    lang: GuardedJsonString,
    content: GuardedJsonString,
}

fn parse_localized_texts(
    value: &StrictValue,
) -> Result<Vec<SignedLocalizedText>, RegistrationError> {
    let encoded = encode_json(value)?;
    let entries: Vec<RawSignedLocalizedText> = serde_json::from_slice(&encoded)
        .map_err(|_error| RegistrationError::from_reason(RegistrationErrorReason::InvalidField))?;
    if entries.is_empty() || entries.len() > MAX_REGISTERED_TEXTS {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::ResourceLimitExceeded,
        ));
    }
    entries
        .into_iter()
        .map(|entry| {
            Ok(SignedLocalizedText::new(
                BoundedText::try_new(&entry.lang)?,
                BoundedText::try_new(&entry.content)?,
            ))
        })
        .collect()
}

fn parse_privacy_policy_uris(value: &StrictValue) -> Result<Vec<BoundedText>, RegistrationError> {
    let StrictValue::Array(entries) = value else {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    };
    if entries.is_empty() || entries.len() > MAX_REGISTERED_TEXTS {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::ResourceLimitExceeded,
        ));
    }
    entries
        .iter()
        .map(|entry| {
            let StrictValue::String(entry) = entry else {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::InvalidField,
                ));
            };
            let canonical = canonical_uri(entry)?;
            BoundedText::try_new(&canonical)
        })
        .collect()
}

fn canonical_uri(value: &str) -> Result<Zeroizing<String>, RegistrationError> {
    let parsed = Url::parse(value)
        .map_err(|_error| RegistrationError::from_reason(RegistrationErrorReason::InvalidUri))?;
    let invalid_uri = parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some();
    let parsed = Zeroizing::new(String::from(parsed));
    if invalid_uri {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidUri,
        ));
    }
    Ok(parsed)
}

fn validate_policy_identifiers(
    policy_identifiers: &[GuardedJsonString],
) -> Result<RegistrationCertificatePolicy, RegistrationError> {
    if policy_identifiers.len() == 1
        && policy_identifiers
            .first()
            .is_some_and(|value| value == ETSI_TS_119_475_WRPRC_POLICY_OID)
    {
        return Ok(RegistrationCertificatePolicy::EtsiTs119475Wrprc);
    }
    Err(RegistrationError::from_reason(
        RegistrationErrorReason::CertificateProfileMismatch,
    ))
}

fn validate_collection_value(value: &StrictValue) -> Result<(), RegistrationError> {
    match value {
        StrictValue::Array(values) if !values.is_empty() => Ok(()),
        StrictValue::Object(values) if !values.is_empty() => Ok(()),
        _ => Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        )),
    }
}

fn validate_wrprc_entitlements(
    value: &StrictValue,
) -> Result<Vec<WrpEntitlement>, RegistrationError> {
    let StrictValue::Array(values) = value else {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    };
    if values.is_empty() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    }
    let mut entitlements = Vec::new();
    entitlements
        .try_reserve_exact(values.len())
        .map_err(|_error| {
            RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
        })?;
    for value in values {
        let StrictValue::String(value) = value else {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            ));
        };
        let entitlement = WrpEntitlement::parse(value)?;
        if entitlements.contains(&entitlement) {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidField,
            ));
        }
        entitlements.push(entitlement);
    }
    Ok(entitlements)
}
