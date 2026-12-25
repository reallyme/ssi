// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa_types::sensitive::{value::Kind, ListValue, Struct, Value};
use identity_core_primitives::validate_json::JsonBoundaryError;
use reallyme_ssi_proto::generated::proto::identity::did::legacy::v1::DomainResponseLegacyJson;
use reallyme_ssi_proto::generated::proto::identity::did::v1::{
    DomainResponse as ProtoResponse, DomainTxtRecords,
};
use thiserror::Error;

use super::DomainResponse;

impl From<&DomainResponse> for ProtoResponse {
    fn from(response: &DomainResponse) -> Self {
        let mut wire = Self::default();
        for (name, records) in &response.dns_txt {
            let mut values = DomainTxtRecords::default();
            for record in records {
                values.records.push(record.as_str().into());
            }
            wire.dns_txt.insert(name.as_str().into(), values);
        }
        for (url, body) in &response.wellknown {
            wire.wellknown
                .insert(url.as_str().into(), body.as_str().into());
        }
        wire
    }
}

impl From<&ProtoResponse> for DomainResponse {
    fn from(wire: &ProtoResponse) -> Self {
        let mut response = Self::default();
        for (name, values) in &wire.dns_txt {
            let records = values.records.iter().map(|text| text.as_ref().to_owned());
            response
                .dns_txt
                .insert(name.as_ref().to_owned(), records.collect());
        }
        for (url, body) in &wire.wellknown {
            response
                .wellknown
                .insert(url.as_ref().to_owned(), body.as_ref().to_owned());
        }
        response
    }
}

impl From<&DomainResponse> for DomainResponseLegacyJson {
    fn from(response: &DomainResponse) -> Self {
        let mut dns_txt = Struct::default();
        for (name, records) in &response.dns_txt {
            let mut values = ListValue::default();
            for record in records {
                values.push(record.as_str());
            }
            dns_txt.insert(name.as_str(), values);
        }
        let mut wellknown = Struct::default();
        for (url, body) in &response.wellknown {
            wellknown.insert(url.as_str(), body.as_str());
        }
        // Presence distinguishes an explicitly emitted empty object from an
        // omitted field in generated ProtoJSON.
        DomainResponseLegacyJson::default()
            .with_dns_txt(Value::from(dns_txt))
            .with_wellknown(Value::from(wellknown))
    }
}

impl TryFrom<&DomainResponseLegacyJson> for DomainResponse {
    type Error = JsonBoundaryError;

    fn try_from(legacy: &DomainResponseLegacyJson) -> Result<Self, Self::Error> {
        let wire = checked_proto(legacy).map_err(|_| JsonBoundaryError::invalid_document())?;
        Ok(Self::from(&wire))
    }
}

impl TryFrom<&str> for DomainResponse {
    type Error = JsonBoundaryError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: DomainResponseLegacyJson = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| JsonBoundaryError::invalid_document())?;
        Self::try_from(&wire)
    }
}

#[derive(Clone, Copy, Debug, Error)]
enum DomainResponseJsonErrorReason {
    #[error("DNS TXT observations must be an object of string arrays")]
    DnsTxt,
    #[error("well-known observations must be an object of strings")]
    WellKnown,
}

fn checked_proto(
    legacy: &DomainResponseLegacyJson,
) -> Result<ProtoResponse, DomainResponseJsonErrorReason> {
    use DomainResponseJsonErrorReason::{DnsTxt, WellKnown};

    let mut wire = ProtoResponse::default();
    if let Some(dns_txt) = legacy.dns_txt.as_option() {
        let Some(Kind::StructValue(dns_txt)) = &dns_txt.kind else {
            return Err(DnsTxt);
        };
        for (name, value) in &dns_txt.fields {
            let Some(Kind::ListValue(list)) = &value.kind else {
                return Err(DnsTxt);
            };
            let mut records = DomainTxtRecords::default();
            for value in &list.values {
                records.records.push(value.as_str().ok_or(DnsTxt)?.into());
            }
            wire.dns_txt.insert(name.clone(), records);
        }
    }
    if let Some(wellknown) = legacy.wellknown.as_option() {
        let Some(Kind::StructValue(wellknown)) = &wellknown.kind else {
            return Err(WellKnown);
        };
        for (url, value) in &wellknown.fields {
            wire.wellknown
                .insert(url.clone(), value.as_str().ok_or(WellKnown)?.into());
        }
    }
    Ok(wire)
}
