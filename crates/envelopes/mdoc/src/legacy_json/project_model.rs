// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional, from_optional_octets, message, octets, optional, optional_octets, required,
    wire, MdocEnvelopeError,
};
use crate::model::{
    DeviceKeyAuthorizations, DeviceKeyInfo, IssuerNameSpaces, IssuerSigned, IssuerSignedItem,
    IssuerSignedItemBytes, MdocDeviceDocument, MdocDeviceResponse, MdocDeviceSigned,
    MdocIssuerSignedDocument, MobileSecurityObject, ValidityInfo, ValueDigests,
};
use reallyme_ssi_proto::GuardedJsonString;

impl From<&IssuerSignedItem> for wire::IssuerSignedItem {
    fn from(source: &IssuerSignedItem) -> Self {
        let mut result = Self::default();
        result.digest_id = source.digest_id;
        result.random = octets(&source.random);
        result.element_identifier = source.element_identifier.clone().into();
        result.element_value_cbor = octets(&source.element_value_cbor);
        result
    }
}

impl TryFrom<&wire::IssuerSignedItem> for IssuerSignedItem {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::IssuerSignedItem) -> Result<Self, Self::Error> {
        let random = required(&value.random)?;
        let element_value = required(&value.element_value_cbor)?;
        Ok(Self {
            digest_id: value.digest_id,
            random: random.value.to_vec(),
            element_identifier: value.element_identifier.to_string(),
            element_value_cbor: element_value.value.to_vec(),
        })
    }
}

impl From<&IssuerSignedItemBytes> for wire::IssuerSignedItemBytes {
    fn from(source: &IssuerSignedItemBytes) -> Self {
        let mut result = Self::default();
        result.tag = source.tag;
        result.bstr = octets(&source.bstr);
        result.received_cbor = optional_octets(source.received_cbor());
        result
    }
}

impl TryFrom<&wire::IssuerSignedItemBytes> for IssuerSignedItemBytes {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::IssuerSignedItemBytes) -> Result<Self, Self::Error> {
        let bstr = required(&value.bstr)?;
        Ok(Self {
            tag: value.tag,
            bstr: bstr.value.to_vec(),
            received_cbor: from_optional_octets(&value.received_cbor),
        })
    }
}

impl From<&ValidityInfo> for wire::ValidityInfo {
    fn from(source: &ValidityInfo) -> Self {
        Self {
            signed: source.signed,
            valid_from: source.valid_from,
            valid_until: source.valid_until,
            expected_update: source.expected_update,
        }
    }
}

impl TryFrom<&wire::ValidityInfo> for ValidityInfo {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::ValidityInfo) -> Result<Self, Self::Error> {
        Ok(Self {
            signed: value.signed,
            valid_from: value.valid_from,
            valid_until: value.valid_until,
            expected_update: value.expected_update,
        })
    }
}

impl From<&DeviceKeyInfo> for wire::DeviceKeyInfo {
    fn from(source: &DeviceKeyInfo) -> Self {
        let mut result = Self::default();
        result.device_key_cose_key_cbor = octets(&source.device_key_cose_key_cbor);
        result.key_authorizations = optional(source.key_authorizations.as_ref());
        result.key_info_cbor = optional_octets(source.key_info_cbor.as_deref());
        result
    }
}

impl TryFrom<&wire::DeviceKeyInfo> for DeviceKeyInfo {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::DeviceKeyInfo) -> Result<Self, Self::Error> {
        let key = required(&value.device_key_cose_key_cbor)?;
        let key_authorizations = from_optional(&value.key_authorizations)?;
        Ok(Self {
            device_key_cose_key_cbor: key.value.to_vec(),
            key_authorizations,
            key_info_cbor: from_optional_octets(&value.key_info_cbor),
        })
    }
}

impl From<&DeviceKeyAuthorizations> for wire::DeviceKeyAuthorizations {
    fn from(source: &DeviceKeyAuthorizations) -> Self {
        let mut result = Self::default();
        result.name_spaces = source.name_spaces.iter().cloned().map(Into::into).collect();
        let mut elements = wire::ElementAuthorizations::default();
        for (namespace, names) in &source.data_elements {
            let mut list = wire::TextList::default();
            list.values = names.iter().cloned().map(Into::into).collect();
            elements.entries.insert(namespace.clone().into(), list);
        }
        result.data_elements = elements.into();
        result
    }
}

impl TryFrom<&wire::DeviceKeyAuthorizations> for DeviceKeyAuthorizations {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::DeviceKeyAuthorizations) -> Result<Self, Self::Error> {
        let data_elements = required(&value.data_elements)?;
        Ok(Self {
            name_spaces: value
                .name_spaces
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect(),
            data_elements: data_elements
                .entries
                .iter()
                .map(|(namespace, names)| {
                    (
                        namespace.to_string(),
                        names
                            .values
                            .iter()
                            .map(|value| value.as_str().to_owned())
                            .collect(),
                    )
                })
                .collect(),
        })
    }
}

fn value_digests_to_wire(value: &ValueDigests) -> wire::ValueDigests {
    let mut result = wire::ValueDigests::default();
    for (namespace, digests) in value {
        let mut entries = wire::DigestMap::default();
        for (id, digest) in digests {
            entries
                .entries
                .insert(*id, wire::Octets::default().with_value(digest.clone()));
        }
        result.entries.insert(namespace.clone().into(), entries);
    }
    result
}

fn value_digests_from_wire(value: &wire::ValueDigests) -> ValueDigests {
    value
        .entries
        .iter()
        .map(|(namespace, digests)| {
            (
                namespace.to_string(),
                digests
                    .entries
                    .iter()
                    .map(|(id, digest)| (*id, digest.value.to_vec()))
                    .collect(),
            )
        })
        .collect()
}

impl From<&MobileSecurityObject> for wire::MobileSecurityObject {
    fn from(source: &MobileSecurityObject) -> Self {
        let mut result = Self::default();
        result.version = source.version.clone().into();
        result.digest_algorithm = source.digest_algorithm.clone().into();
        result.doc_type = source.doc_type.clone().into();
        result.validity_info = message(&source.validity_info);
        result.device_key_info = message(&source.device_key_info);
        result.value_digests = value_digests_to_wire(&source.value_digests).into();
        result.status = optional(source.status.as_ref());
        result
    }
}

impl TryFrom<&wire::MobileSecurityObject> for MobileSecurityObject {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MobileSecurityObject) -> Result<Self, Self::Error> {
        let digests = required(&value.value_digests)?;
        let validity_info = ValidityInfo::try_from(required(&value.validity_info)?)?;
        let device_key_info = DeviceKeyInfo::try_from(required(&value.device_key_info)?)?;
        let status = from_optional(&value.status)?;
        // Finish all fallible nested validation before allocating unguarded
        // domain strings/maps. The completed domain model then owns cleanup.
        Ok(Self {
            version: value.version.to_string(),
            digest_algorithm: value.digest_algorithm.to_string(),
            doc_type: value.doc_type.to_string(),
            validity_info,
            device_key_info,
            value_digests: value_digests_from_wire(digests),
            status,
        })
    }
}

fn namespaces_to_wire(value: &IssuerNameSpaces) -> wire::IssuerNameSpaces {
    let mut result = wire::IssuerNameSpaces::default();
    for (namespace, items) in value {
        let mut list = wire::IssuerItemList::default();
        list.items = items.iter().map(From::from).collect();
        result.entries.insert(namespace.clone().into(), list);
    }
    result
}

fn namespaces_from_wire(
    value: &wire::IssuerNameSpaces,
) -> Result<IssuerNameSpaces, MdocEnvelopeError> {
    // Retain borrowed keys until every item converts successfully. A failed
    // later item drops only wiping item owners, never ordinary map-key copies.
    let entries: Vec<(&GuardedJsonString, Vec<IssuerSignedItemBytes>)> = value
        .entries
        .iter()
        .map(|(namespace, items)| {
            let converted = items
                .items
                .iter()
                .map(IssuerSignedItemBytes::try_from)
                .collect::<Result<_, _>>()?;
            Ok((namespace, converted))
        })
        .collect::<Result<_, MdocEnvelopeError>>()?;
    Ok(entries
        .into_iter()
        .map(|(namespace, items)| (namespace.to_string(), items))
        .collect())
}

impl From<&IssuerSigned> for wire::IssuerSigned {
    fn from(source: &IssuerSigned) -> Self {
        let mut result = Self::default();
        result.name_spaces = source
            .name_spaces
            .as_ref()
            .map(namespaces_to_wire)
            .map_or_else(buffa::MessageField::none, Into::into);
        result.issuer_auth = octets(&source.issuer_auth);
        result
    }
}

impl TryFrom<&wire::IssuerSigned> for IssuerSigned {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::IssuerSigned) -> Result<Self, Self::Error> {
        let issuer_auth = required(&value.issuer_auth)?;
        let name_spaces = value
            .name_spaces
            .as_option()
            .map(namespaces_from_wire)
            .transpose()?;
        Ok(Self {
            name_spaces,
            issuer_auth: issuer_auth.value.to_vec(),
        })
    }
}

impl From<&MdocIssuerSignedDocument> for wire::MdocIssuerSignedDocument {
    fn from(source: &MdocIssuerSignedDocument) -> Self {
        Self::default()
            .with_doc_type(source.doc_type.clone())
            .with_issuer_signed(wire::IssuerSigned::from(&source.issuer_signed))
    }
}

impl TryFrom<&wire::MdocIssuerSignedDocument> for MdocIssuerSignedDocument {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocIssuerSignedDocument) -> Result<Self, Self::Error> {
        let issuer_signed = IssuerSigned::try_from(required(&value.issuer_signed)?)?;
        Ok(Self {
            doc_type: value.doc_type.to_string(),
            issuer_signed,
        })
    }
}

impl From<&MdocDeviceResponse> for wire::MdocDeviceResponse {
    fn from(source: &MdocDeviceResponse) -> Self {
        let mut result = Self::default();
        result.version = source.version.clone().into();
        result.documents = source.documents.iter().map(From::from).collect();
        result.status = source.status;
        result
    }
}

impl TryFrom<&wire::MdocDeviceResponse> for MdocDeviceResponse {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocDeviceResponse) -> Result<Self, Self::Error> {
        let documents = value
            .documents
            .iter()
            .map(MdocDeviceDocument::try_from)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            version: value.version.to_string(),
            documents,
            status: value.status,
        })
    }
}

impl From<&MdocDeviceDocument> for wire::MdocDeviceDocument {
    fn from(source: &MdocDeviceDocument) -> Self {
        Self::default()
            .with_doc_type(source.doc_type.clone())
            .with_issuer_signed(wire::MdocIssuerSignedDocument::from(&source.issuer_signed))
            .with_device_signed(wire::MdocDeviceSigned::from(&source.device_signed))
    }
}

impl TryFrom<&wire::MdocDeviceDocument> for MdocDeviceDocument {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocDeviceDocument) -> Result<Self, Self::Error> {
        let issuer_signed = MdocIssuerSignedDocument::try_from(required(&value.issuer_signed)?)?;
        let device_signed = MdocDeviceSigned::try_from(required(&value.device_signed)?)?;
        Ok(Self {
            doc_type: value.doc_type.to_string(),
            issuer_signed,
            device_signed,
        })
    }
}

impl From<&MdocDeviceSigned> for wire::MdocDeviceSigned {
    fn from(source: &MdocDeviceSigned) -> Self {
        Self::default()
            .with_name_spaces_cbor(
                wire::Octets::default().with_value(source.name_spaces_cbor.clone()),
            )
            .with_device_auth(wire::Octets::default().with_value(source.device_auth.clone()))
    }
}

impl TryFrom<&wire::MdocDeviceSigned> for MdocDeviceSigned {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocDeviceSigned) -> Result<Self, Self::Error> {
        let namespaces = required(&value.name_spaces_cbor)?;
        let auth = required(&value.device_auth)?;
        Ok(Self {
            name_spaces_cbor: namespaces.value.to_vec(),
            device_auth: auth.value.to_vec(),
        })
    }
}
