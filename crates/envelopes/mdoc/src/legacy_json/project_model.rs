// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional, from_optional_octets, message, octets, optional, optional_octets, required,
    wire, MdocJsonErrorReason, Projection,
};
use crate::model::{
    DeviceKeyAuthorizations, DeviceKeyInfo, IssuerNameSpaces, IssuerSigned, IssuerSignedItem,
    IssuerSignedItemBytes, MdocDeviceDocument, MdocDeviceResponse, MdocDeviceSigned,
    MdocIssuerSignedDocument, MobileSecurityObject, ValidityInfo, ValueDigests,
};
use reallyme_ssi_proto::GuardedJsonString;

impl Projection for IssuerSignedItem {
    type Wire = wire::IssuerSignedItem;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.digest_id = self.digest_id;
        result.random = octets(&self.random);
        result.element_identifier = self.element_identifier.clone().into();
        result.element_value_cbor = octets(&self.element_value_cbor);
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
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
json_adapter!(IssuerSignedItem);

impl Projection for IssuerSignedItemBytes {
    type Wire = wire::IssuerSignedItemBytes;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.tag = self.tag;
        result.bstr = octets(&self.bstr);
        result.received_cbor = optional_octets(self.received_cbor());
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let bstr = required(&value.bstr)?;
        Ok(Self {
            tag: value.tag,
            bstr: bstr.value.to_vec(),
            received_cbor: from_optional_octets(&value.received_cbor),
        })
    }
}
json_adapter!(IssuerSignedItemBytes);

impl Projection for ValidityInfo {
    type Wire = wire::ValidityInfo;
    fn to_wire(&self) -> Self::Wire {
        Self::Wire {
            signed: self.signed,
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            expected_update: self.expected_update,
        }
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        Ok(Self {
            signed: value.signed,
            valid_from: value.valid_from,
            valid_until: value.valid_until,
            expected_update: value.expected_update,
        })
    }
}
json_adapter!(ValidityInfo);

impl Projection for DeviceKeyInfo {
    type Wire = wire::DeviceKeyInfo;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.device_key_cose_key_cbor = octets(&self.device_key_cose_key_cbor);
        result.key_authorizations = optional(self.key_authorizations.as_ref());
        result.key_info_cbor = optional_octets(self.key_info_cbor.as_deref());
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let key = required(&value.device_key_cose_key_cbor)?;
        let key_authorizations = from_optional(&value.key_authorizations)?;
        Ok(Self {
            device_key_cose_key_cbor: key.value.to_vec(),
            key_authorizations,
            key_info_cbor: from_optional_octets(&value.key_info_cbor),
        })
    }
}
json_adapter!(DeviceKeyInfo);

impl Projection for DeviceKeyAuthorizations {
    type Wire = wire::DeviceKeyAuthorizations;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.name_spaces = self.name_spaces.iter().cloned().map(Into::into).collect();
        let mut elements = wire::ElementAuthorizations::default();
        for (namespace, names) in &self.data_elements {
            let mut list = wire::TextList::default();
            list.values = names.iter().cloned().map(Into::into).collect();
            elements.entries.insert(namespace.clone().into(), list);
        }
        result.data_elements = elements.into();
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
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
json_adapter!(DeviceKeyAuthorizations);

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

impl Projection for MobileSecurityObject {
    type Wire = wire::MobileSecurityObject;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.version = self.version.clone().into();
        result.digest_algorithm = self.digest_algorithm.clone().into();
        result.doc_type = self.doc_type.clone().into();
        result.validity_info = message(&self.validity_info);
        result.device_key_info = message(&self.device_key_info);
        result.value_digests = value_digests_to_wire(&self.value_digests).into();
        result.status = optional(self.status.as_ref());
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let digests = required(&value.value_digests)?;
        let validity_info = ValidityInfo::from_wire(required(&value.validity_info)?)?;
        let device_key_info = DeviceKeyInfo::from_wire(required(&value.device_key_info)?)?;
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
json_adapter!(MobileSecurityObject);

fn namespaces_to_wire(value: &IssuerNameSpaces) -> wire::IssuerNameSpaces {
    let mut result = wire::IssuerNameSpaces::default();
    for (namespace, items) in value {
        let mut list = wire::IssuerItemList::default();
        list.items = items.iter().map(Projection::to_wire).collect();
        result.entries.insert(namespace.clone().into(), list);
    }
    result
}

fn namespaces_from_wire(
    value: &wire::IssuerNameSpaces,
) -> Result<IssuerNameSpaces, MdocJsonErrorReason> {
    // Retain borrowed keys until every item converts successfully. A failed
    // later item drops only wiping item owners, never ordinary map-key copies.
    let entries: Vec<(&GuardedJsonString, Vec<IssuerSignedItemBytes>)> = value
        .entries
        .iter()
        .map(|(namespace, items)| {
            let converted = items
                .items
                .iter()
                .map(IssuerSignedItemBytes::from_wire)
                .collect::<Result<_, _>>()?;
            Ok((namespace, converted))
        })
        .collect::<Result<_, MdocJsonErrorReason>>()?;
    Ok(entries
        .into_iter()
        .map(|(namespace, items)| (namespace.to_string(), items))
        .collect())
}

impl Projection for IssuerSigned {
    type Wire = wire::IssuerSigned;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.name_spaces = self
            .name_spaces
            .as_ref()
            .map(namespaces_to_wire)
            .map_or_else(buffa::MessageField::none, Into::into);
        result.issuer_auth = octets(&self.issuer_auth);
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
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
json_adapter!(IssuerSigned);

impl Projection for MdocIssuerSignedDocument {
    type Wire = wire::MdocIssuerSignedDocument;
    fn to_wire(&self) -> Self::Wire {
        Self::Wire::default()
            .with_doc_type(self.doc_type.clone())
            .with_issuer_signed(self.issuer_signed.to_wire())
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let issuer_signed = IssuerSigned::from_wire(required(&value.issuer_signed)?)?;
        Ok(Self {
            doc_type: value.doc_type.to_string(),
            issuer_signed,
        })
    }
}
json_adapter!(MdocIssuerSignedDocument);

impl Projection for MdocDeviceResponse {
    type Wire = wire::MdocDeviceResponse;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.version = self.version.clone().into();
        result.documents = self.documents.iter().map(Projection::to_wire).collect();
        result.status = self.status;
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let documents = value
            .documents
            .iter()
            .map(MdocDeviceDocument::from_wire)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            version: value.version.to_string(),
            documents,
            status: value.status,
        })
    }
}
json_adapter!(MdocDeviceResponse);

impl Projection for MdocDeviceDocument {
    type Wire = wire::MdocDeviceDocument;
    fn to_wire(&self) -> Self::Wire {
        Self::Wire::default()
            .with_doc_type(self.doc_type.clone())
            .with_issuer_signed(self.issuer_signed.to_wire())
            .with_device_signed(self.device_signed.to_wire())
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let issuer_signed = MdocIssuerSignedDocument::from_wire(required(&value.issuer_signed)?)?;
        let device_signed = MdocDeviceSigned::from_wire(required(&value.device_signed)?)?;
        Ok(Self {
            doc_type: value.doc_type.to_string(),
            issuer_signed,
            device_signed,
        })
    }
}
json_adapter!(MdocDeviceDocument);

impl Projection for MdocDeviceSigned {
    type Wire = wire::MdocDeviceSigned;
    fn to_wire(&self) -> Self::Wire {
        Self::Wire::default()
            .with_name_spaces_cbor(
                wire::Octets::default().with_value(self.name_spaces_cbor.clone()),
            )
            .with_device_auth(wire::Octets::default().with_value(self.device_auth.clone()))
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let namespaces = required(&value.name_spaces_cbor)?;
        let auth = required(&value.device_auth)?;
        Ok(Self {
            name_spaces_cbor: namespaces.value.to_vec(),
            device_auth: auth.value.to_vec(),
        })
    }
}
json_adapter!(MdocDeviceSigned);
