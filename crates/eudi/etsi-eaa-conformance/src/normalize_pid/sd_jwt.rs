// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::VerifiedSdJwt;
use reallyme_ssi_proto::generated::legacy_json::{LegacyJsonObject, LegacyJsonValue};

use super::{
    address, attribute, birth_place, calendar_date, country, nationalities, normalized,
    sd_jwt_birth_date, sex, text, EudiPidFormat, Kind, NormalizedNaturalPersonPid,
    PidAttributeSource, PidValue, INVALID,
};
use crate::{
    pid_claims::{claim_locations::CLAIMS, valid_jpeg_data_url, MAX_NATIONALITIES},
    BirthPlace, ConformanceError, Result, EU_PID_SD_JWT_VCT,
};

const BIRTH_PLACE_KEYS: &[&str] = &["country", "region", "locality"];

include!("generated/sd_jwt_operations_api.rs");

fn normalize_sd_jwt_pid_impl(credential: &VerifiedSdJwt) -> Result<NormalizedNaturalPersonPid> {
    project_sd_jwt_pid(credential.issuer_payload(), credential.resolved_payload())
}

pub(super) fn project_sd_jwt_pid(
    issuer: &LegacyJsonValue,
    resolved: &LegacyJsonValue,
) -> Result<NormalizedNaturalPersonPid> {
    if issuer.get("vct").and_then(LegacyJsonValue::as_str) != Some(EU_PID_SD_JWT_VCT) {
        return Err(ConformanceError::InvalidSdJwtProfile);
    }
    if !resolved.is_object()
        || resolved
            .get("address")
            .is_some_and(|address| !address.is_object())
    {
        return Err(INVALID);
    }
    let mut output = normalized(EudiPidFormat::SdJwtVc);
    for claim in CLAIMS {
        let Some(value) = claim_at(resolved, claim.sd_jwt) else {
            continue;
        };
        let before = claim_at(issuer, claim.sd_jwt);
        if has_only_unresolved_disclosures(claim.kind, before, value) {
            continue;
        }
        let source = source_of(claim.kind, before, value);
        output.attributes.push(attribute(
            claim.id,
            source,
            project_value(claim.kind, value)?,
        ));
    }
    Ok(output)
}

// PID claim locations are fixed object paths. No array selectors or
// user-provided pointer escapes are part of this profile.
fn claim_at<'a>(root: &'a LegacyJsonValue, path: &'static str) -> Option<&'a LegacyJsonValue> {
    path.strip_prefix('/')?
        .split('/')
        .try_fold(root, |node, name| node.get(name))
}

fn has_only_unresolved_disclosures(
    kind: Kind,
    original: Option<&LegacyJsonValue>,
    resolved: &LegacyJsonValue,
) -> bool {
    match (
        kind,
        original.and_then(LegacyJsonValue::as_array),
        resolved.as_array(),
        original.and_then(LegacyJsonValue::as_object),
        resolved.as_object(),
    ) {
        (Kind::Nationalities, Some(before), Some(after), _, _) => {
            after.is_empty()
                && !before.is_empty()
                && before.iter().all(|item| item.get("...").is_some())
        }
        (Kind::BirthPlace, _, _, Some(before), Some(after)) => {
            after.is_empty() && before.get("_sd").is_some()
        }
        _ => false,
    }
}

fn source_of(
    kind: Kind,
    original: Option<&LegacyJsonValue>,
    current: &LegacyJsonValue,
) -> PidAttributeSource {
    use PidAttributeSource as Source;

    let Some(original) = original else {
        return Source::SdJwtDisclosure;
    };
    let (signed, visible) = match (
        kind,
        original.as_array(),
        current.as_array(),
        original.as_object(),
        current.as_object(),
    ) {
        (Kind::BirthPlace, _, _, Some(before), Some(after)) => {
            let visible = BIRTH_PLACE_KEYS
                .iter()
                .filter(|key| after.contains_key(key));
            let signed = visible
                .clone()
                .filter(|key| before.contains_key(key))
                .count();
            (signed, visible.count())
        }
        (Kind::Nationalities, Some(before), Some(after), _, _) => (
            before.iter().filter(|value| value.is_string()).count(),
            after.len(),
        ),
        _ => return Source::SdJwtIssuerPayload,
    };
    if signed == visible {
        Source::SdJwtIssuerPayload
    } else if signed == 0 {
        Source::SdJwtDisclosure
    } else {
        Source::SdJwtIssuerPayloadAndDisclosure
    }
}

fn project_value(kind: Kind, value: &LegacyJsonValue) -> Result<PidValue> {
    match kind {
        Kind::Text => text(value.as_str().ok_or(INVALID)?),
        Kind::Address => address(value.as_str().ok_or(INVALID)?),
        Kind::Country => country(value.as_str().ok_or(INVALID)?),
        Kind::BirthDate => sd_jwt_birth_date(value.as_str().ok_or(INVALID)?),
        Kind::AdministrativeDate => calendar_date(value.as_str().ok_or(INVALID)?),
        Kind::BirthPlace => project_birth_place(value.as_object().ok_or(INVALID)?),
        Kind::Nationalities => {
            let values = value
                .as_array()
                .filter(|values| values.len() <= MAX_NATIONALITIES)
                .ok_or(INVALID)?;
            let codes = values
                .iter()
                .map(|entry| entry.as_str().ok_or(INVALID))
                .collect::<Result<Vec<_>>>()?;
            nationalities(&codes)
        }
        Kind::Portrait => {
            let source = value.as_str().ok_or(ConformanceError::InvalidPidPortrait)?;
            if !source.is_empty() && !valid_jpeg_data_url(source) {
                return Err(ConformanceError::InvalidPidPortrait);
            }
            Ok(PidValue::PortraitJpegDataUrl(source.to_owned().into()))
        }
        Kind::Sex => sex(value.as_u64().ok_or(INVALID)?),
    }
}

fn project_birth_place(value: &LegacyJsonObject) -> Result<PidValue> {
    let field = |key| {
        value
            .get(key)
            .map(|value| value.as_str().ok_or(INVALID))
            .transpose()
    };
    birth_place(BirthPlace {
        country: field("country")?,
        region: field("region")?,
        locality: field("locality")?,
    })
}
