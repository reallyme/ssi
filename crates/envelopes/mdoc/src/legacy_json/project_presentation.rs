// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional_octets, message, octets, optional_octets, required, wire, MdocEnvelopeError,
};
use crate::present::{BuildMdocDeviceResponseInput, IssuerNamespaceSelection};
use crate::MdocIssuerSignedDocument;

impl From<&IssuerNamespaceSelection> for wire::IssuerNamespaceSelection {
    fn from(source: &IssuerNamespaceSelection) -> Self {
        let mut result = Self::default();
        result.namespace = source.namespace.clone().into();
        result.element_identifiers = source
            .element_identifiers
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        result
    }
}

impl TryFrom<&wire::IssuerNamespaceSelection> for IssuerNamespaceSelection {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::IssuerNamespaceSelection) -> Result<Self, Self::Error> {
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

impl From<&BuildMdocDeviceResponseInput> for wire::BuildMdocDeviceResponseInput {
    fn from(source: &BuildMdocDeviceResponseInput) -> Self {
        let mut result = Self::default();
        result.issuer_signed = message(&source.issuer_signed);
        result.session_transcript_cbor = octets(&source.session_transcript_cbor);
        result.device_name_spaces_cbor = optional_octets(source.device_name_spaces_cbor.as_deref());
        if let Some(selections) = &source.issuer_namespaces {
            let mut list = wire::NamespaceSelections::default();
            list.values = selections.iter().map(From::from).collect();
            result.issuer_namespaces = list.into();
        }
        result
    }
}

impl TryFrom<&wire::BuildMdocDeviceResponseInput> for BuildMdocDeviceResponseInput {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::BuildMdocDeviceResponseInput) -> Result<Self, Self::Error> {
        let transcript = required(&value.session_transcript_cbor)?;
        let issuer_signed = MdocIssuerSignedDocument::try_from(required(&value.issuer_signed)?)?;
        let issuer_namespaces = value
            .issuer_namespaces
            .as_option()
            .map(|list| {
                list.values
                    .iter()
                    .map(IssuerNamespaceSelection::try_from)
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
