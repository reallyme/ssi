// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use buffa::json::GuardedJsonMessage;
use reallyme_ssi_proto::generated::legacy_registration::LegacyWrprcSemanticClaims;
use reallyme_ssi_proto::GuardedBytes;
use reallyme_ssi_proto::GuardedJsonString;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    ParsedRegistrationCertificate, RegisteredCredentialFormat, RegistrationCertificatePolicy,
    SignedLocalizedText, ETSI_TS_119_475_WRPRC_POLICY_OID,
};
use crate::json::{
    canonical_json, deserialize_strict, RegistrationProjection, StrictValue, MAX_JSON_BYTES,
};
use crate::{
    ArtifactDigest, BoundedText, CredentialRequest, RegistrationError, RegistrationErrorReason,
    WrpEntitlement,
};
use reallyme_ssi_proto::generated::legacy_json::__buffa::oneof::legacy_json_value::Kind;

const MAX_WRPRC_VALIDITY_SECONDS: u64 = 31_622_400;
const MAX_REGISTERED_TEXTS: usize = 128;

#[cfg(test)]
#[path = "digest_tests.rs"]
mod digest_tests;

#[cfg(test)]
#[path = "parse_cleanup_tests.rs"]
mod parse_cleanup_tests;

include!("generated/parse_operations_api.rs");

fn parse_registration_certificate_impl(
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
    let raw = RawWrprc::try_from(claims)?;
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

// Decode signed input separately from the normalized semantic claims.
include!("generated/parse_projection.rs");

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

fn encode_external_json<T: RegistrationProjection + ?Sized>(
    value: &T,
) -> Result<GuardedBytes, RegistrationError> {
    let mut encoded = value
        .project()?
        .guarded_json_bytes(MAX_JSON_BYTES)
        .map_err(|_| {
            RegistrationError::from_reason(RegistrationErrorReason::SerializationFailed)
        })?;
    Ok(core::mem::take(&mut *encoded).into())
}

fn parse_localized_texts(
    value: &StrictValue,
) -> Result<Vec<SignedLocalizedText>, RegistrationError> {
    let entries = crate::json::project_array::<RawSignedLocalizedText>(value)?;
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
    let Some(Kind::ArrayValue(array)) = value.kind.as_ref() else {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    };
    let entries = &*array.values;
    if entries.is_empty() || entries.len() > MAX_REGISTERED_TEXTS {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::ResourceLimitExceeded,
        ));
    }
    entries
        .iter()
        .map(|entry| {
            let Some(Kind::StringValue(entry)) = entry.kind.as_ref() else {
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
    match value.kind.as_ref() {
        Some(Kind::ArrayValue(array)) if !array.values.is_empty() => Ok(()),
        Some(Kind::ObjectValue(object)) if !object.members.is_empty() => Ok(()),
        _ => Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        )),
    }
}

fn validate_wrprc_entitlements(
    value: &StrictValue,
) -> Result<Vec<WrpEntitlement>, RegistrationError> {
    let Some(Kind::ArrayValue(array)) = value.kind.as_ref() else {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    };
    let values = &*array.values;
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
        let Some(Kind::StringValue(value)) = value.kind.as_ref() else {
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
