// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa_types::sensitive::Timestamp;
use reallyme_codec::cbor::general::{validate_exact, Item, Limits, MajorType, Profile};
use reallyme_mdoc::{IssuerSignedItemBytes, VerifiedMdoc, ENCODED_CBOR_DATA_ITEM_TAG};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::{
    address, attribute, birth_place, calendar_date, country, nationalities, normalized, sex, text,
    EudiPidFormat, Kind, NormalizedNaturalPersonPid, PidAttributeSource, PidValue, INVALID,
};
use crate::{
    pid_claims::{claim_locations::CLAIMS, valid_jpeg_bytes, MAX_NATIONALITIES},
    BirthPlace, ConformanceError, Result, EU_PID_MDOC_TYPE,
};

const FULL_DATE_TAG: u64 = 1004;
const DATE_TIME_TAG: u64 = 0;
const UTC_WHOLE_SECONDS_BYTES: usize = 20;

/// Project the available authenticated issuer-signed elements of a base EUDI PID mdoc.
///
/// Only the rulebook's PID namespace is read. CBOR `full-date` and `tdate`
/// remain distinct, and missing data elements create no value assertion.
///
/// # Errors
///
/// Returns a typed error for a different document type or an incorrectly
/// encoded or repeated PID data element.
pub fn normalize_mdoc_pid(credential: &VerifiedMdoc) -> Result<NormalizedNaturalPersonPid> {
    if credential.doc_type() != EU_PID_MDOC_TYPE {
        return Err(ConformanceError::InvalidMdocProfile);
    }
    let elements = credential
        .namespaces()
        .and_then(|namespaces| namespaces.get(EU_PID_MDOC_TYPE));
    project_mdoc_pid(elements.map_or(&[], Vec::as_slice))
}

pub(super) fn project_mdoc_pid(
    elements: &[IssuerSignedItemBytes],
) -> Result<NormalizedNaturalPersonPid> {
    let mut output = normalized(EudiPidFormat::IsoMdoc);
    let mut mapped = Vec::new();
    for element in elements {
        let (name, value) = issuer_element(element)?;
        let Some(claim) = CLAIMS.iter().find(|claim| claim.mdoc == Some(name)) else {
            continue;
        };
        if mapped
            .iter()
            .any(|entry: &super::NormalizedPidAttribute| entry.identifier == claim.id)
        {
            return Err(INVALID);
        }
        mapped.push(attribute(
            claim.id,
            PidAttributeSource::MdocIssuerSignedElement,
            project_value(claim.kind, &value)?,
        ));
    }
    mapped.sort_by_key(|entry| entry.identifier.to_i32());
    output.attributes = mapped.into();
    Ok(output)
}

fn issuer_element(element: &IssuerSignedItemBytes) -> Result<(&str, Item<'_>)> {
    if element.tag != ENCODED_CBOR_DATA_ITEM_TAG {
        return Err(INVALID);
    }
    // Stay on the authenticated item bytes so preferred-width checks cannot be
    // bypassed by round-tripping a received value through a native tree.
    let item = validate_exact(&element.bstr, Profile::preferred(), Limits::default())
        .map_err(|_| INVALID)?;
    if item.frame().header().major_type() != MajorType::Map {
        return Err(INVALID);
    }
    let mut name = None;
    let mut value = None;
    let mut fields = item.children().map_err(|_| INVALID)?;
    while let Some(key) = fields.next() {
        let key = key
            .map_err(|_| INVALID)?
            .frame()
            .as_text()
            .map_err(|_| INVALID)?;
        let child = fields.next().ok_or(INVALID)?.map_err(|_| INVALID)?;
        match key {
            "elementIdentifier" => name = Some(child.frame().as_text().map_err(|_| INVALID)?),
            "elementValue" => value = Some(child),
            _ => {}
        }
    }
    Ok((name.ok_or(INVALID)?, value.ok_or(INVALID)?))
}

pub(super) fn project_value(kind: Kind, item: &Item<'_>) -> Result<PidValue> {
    let frame = item.frame();
    match kind {
        Kind::Text => text(frame.as_text().map_err(|_| INVALID)?),
        Kind::Address => address(frame.as_text().map_err(|_| INVALID)?),
        Kind::Country => country(frame.as_text().map_err(|_| INVALID)?),
        Kind::BirthDate | Kind::AdministrativeDate => date(kind, item),
        Kind::BirthPlace => project_birth_place(item),
        Kind::Nationalities => project_nationalities(item),
        Kind::Portrait => {
            let bytes = frame
                .as_bytes()
                .map_err(|_| ConformanceError::InvalidPidPortrait)?;
            if !bytes.is_empty() && !valid_jpeg_bytes(bytes) {
                return Err(ConformanceError::InvalidPidPortrait);
            }
            Ok(PidValue::PortraitJpeg(bytes.to_vec().into()))
        }
        Kind::Sex => {
            let value = frame.integer().map_err(|_| INVALID)?;
            if value.is_negative() {
                return Err(INVALID);
            }
            sex(value.argument())
        }
    }
}

fn date(kind: Kind, item: &Item<'_>) -> Result<PidValue> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Tag {
        return Err(INVALID);
    }
    let child = item
        .children()
        .map_err(|_| INVALID)?
        .next()
        .ok_or(INVALID)?
        .map_err(|_| INVALID)?;
    let source = child.frame().as_text().map_err(|_| INVALID)?;
    match (kind, header.argument()) {
        (_, Some(FULL_DATE_TAG)) => calendar_date(source),
        (Kind::AdministrativeDate, Some(DATE_TIME_TAG)) => utc_instant(source),
        _ => Err(INVALID),
    }
}

fn utc_instant(source: &str) -> Result<PidValue> {
    // Rulebook tdate uses whole seconds and the literal UTC suffix.
    if source.len() != UTC_WHOLE_SECONDS_BYTES || !source.ends_with('Z') {
        return Err(INVALID);
    }
    let timestamp = OffsetDateTime::parse(source, &Rfc3339).map_err(|_| INVALID)?;
    if timestamp.year() < 1 || timestamp.nanosecond() != 0 {
        return Err(INVALID);
    }
    Ok(PidValue::UtcInstant(Box::new(
        Timestamp::default().with_seconds(timestamp.unix_timestamp()),
    )))
}

fn project_birth_place(item: &Item<'_>) -> Result<PidValue> {
    if item.frame().header().major_type() != MajorType::Map {
        return Err(INVALID);
    }
    let mut children = item.children().map_err(|_| INVALID)?;
    let mut place = BirthPlace {
        country: None,
        region: None,
        locality: None,
    };
    while let Some(key) = children.next() {
        let key = key
            .map_err(|_| INVALID)?
            .frame()
            .as_text()
            .map_err(|_| INVALID)?;
        let value = children
            .next()
            .ok_or(INVALID)?
            .map_err(|_| INVALID)?
            .frame()
            .as_text()
            .map_err(|_| INVALID)?;
        let slot = match key {
            "country" => &mut place.country,
            "region" => &mut place.region,
            "locality" => &mut place.locality,
            _ => return Err(INVALID),
        };
        *slot = Some(value);
    }
    birth_place(place)
}

fn project_nationalities(item: &Item<'_>) -> Result<PidValue> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Array
        || header
            .argument()
            .and_then(|count| usize::try_from(count).ok())
            .is_none_or(|count| count > MAX_NATIONALITIES)
    {
        return Err(INVALID);
    }
    let values = item
        .children()
        .map_err(|_| INVALID)?
        .map(|value| {
            value
                .map_err(|_| INVALID)?
                .frame()
                .as_text()
                .map_err(|_| INVALID)
        })
        .collect::<Result<Vec<_>>>()?;
    nationalities(&values)
}
