// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional_octets, message, octets, optional_octets, required, wire, MdocJsonErrorReason,
    Projection,
};
use crate::present::{BuildMdocDeviceResponseInput, IssuerNamespaceSelection};
use crate::MdocIssuerSignedDocument;

impl Projection for IssuerNamespaceSelection {
    type Wire = wire::IssuerNamespaceSelection;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.namespace = self.namespace.clone().into();
        result.element_identifiers = self
            .element_identifiers
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        Ok(Self {
            namespace: value.namespace.to_string(),
            element_identifiers: value
                .element_identifiers
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect(),
        })
    }
}
json_adapter!(IssuerNamespaceSelection);

impl Projection for BuildMdocDeviceResponseInput {
    type Wire = wire::BuildMdocDeviceResponseInput;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.issuer_signed = message(&self.issuer_signed);
        result.session_transcript_cbor = octets(&self.session_transcript_cbor);
        result.device_name_spaces_cbor = optional_octets(self.device_name_spaces_cbor.as_deref());
        if let Some(selections) = &self.issuer_namespaces {
            let mut list = wire::NamespaceSelections::default();
            list.values = selections.iter().map(Projection::to_wire).collect();
            result.issuer_namespaces = list.into();
        }
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let transcript = required(&value.session_transcript_cbor)?;
        let issuer_signed = MdocIssuerSignedDocument::from_wire(required(&value.issuer_signed)?)?;
        let issuer_namespaces = value
            .issuer_namespaces
            .as_option()
            .map(|list| {
                list.values
                    .iter()
                    .map(IssuerNamespaceSelection::from_wire)
                    .collect::<Result<_, _>>()
            })
            .transpose()?;
        Ok(Self {
            issuer_signed,
            session_transcript_cbor: transcript.value.to_vec(),
            device_name_spaces_cbor: from_optional_octets(&value.device_name_spaces_cbor),
            issuer_namespaces,
        })
    }
}
json_adapter!(BuildMdocDeviceResponseInput);
