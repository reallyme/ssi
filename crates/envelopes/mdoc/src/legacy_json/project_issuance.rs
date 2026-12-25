// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional, from_optional_octets, message, octets, optional, optional_octets, required,
    wire, MdocEnvelopeError,
};
use crate::issue::{IssuedMdoc, MdocElement, MdocIssueConfig};
use crate::{MdocIssuerSignedDocument, MobileSecurityObject, ValidityInfo};

impl From<&MdocIssueConfig> for wire::MdocIssueConfig {
    fn from(source: &MdocIssueConfig) -> Self {
        let mut result = Self::default();
        result.doc_type = source.doc_type.clone().into();
        result.validity = message(&source.validity);
        result.device_key_cose_key_cbor = octets(&source.device_key_cose_key_cbor);
        result.include_namespaces = source.include_namespaces;
        result.digest_algorithm = source.digest_algorithm.clone().into();
        result.digest_id_per_namespace = source.digest_id_per_namespace;
        result.status = optional(source.status.as_ref());
        result.key_authorizations = optional(source.key_authorizations.as_ref());
        result.key_info_cbor = optional_octets(source.key_info_cbor.as_deref());
        result
    }
}

impl TryFrom<&wire::MdocIssueConfig> for MdocIssueConfig {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocIssueConfig) -> Result<Self, Self::Error> {
        let key = required(&value.device_key_cose_key_cbor)?;
        let validity = ValidityInfo::try_from(required(&value.validity)?)?;
        let status = from_optional(&value.status)?;
        let key_authorizations = from_optional(&value.key_authorizations)?;
        Ok(Self {
            doc_type: value.doc_type.to_string(),
            validity,
            device_key_cose_key_cbor: key.value.to_vec(),
            include_namespaces: value.include_namespaces,
            digest_algorithm: value.digest_algorithm.to_string(),
            digest_id_per_namespace: value.digest_id_per_namespace,
            status,
            key_authorizations,
            key_info_cbor: from_optional_octets(&value.key_info_cbor),
        })
    }
}

impl From<&MdocElement> for wire::MdocElement {
    fn from(source: &MdocElement) -> Self {
        let mut result = Self::default();
        result.namespace = source.namespace.clone().into();
        result.element_identifier = source.element_identifier.clone().into();
        result.element_value_cbor = octets(&source.element_value_cbor);
        result.random = octets(&source.random);
        result
    }
}

impl TryFrom<&wire::MdocElement> for MdocElement {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocElement) -> Result<Self, Self::Error> {
        let element_value = required(&value.element_value_cbor)?;
        let random = required(&value.random)?;
        Ok(Self {
            namespace: value.namespace.to_string(),
            element_identifier: value.element_identifier.to_string(),
            element_value_cbor: element_value.value.to_vec(),
            random: random.value.to_vec(),
        })
    }
}

impl From<&IssuedMdoc> for wire::IssuedMdoc {
    fn from(source: &IssuedMdoc) -> Self {
        Self::default()
            .with_document(wire::MdocIssuerSignedDocument::from(&source.document))
            .with_mobile_security_object(wire::MobileSecurityObject::from(
                &source.mobile_security_object,
            ))
    }
}

impl TryFrom<&wire::IssuedMdoc> for IssuedMdoc {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::IssuedMdoc) -> Result<Self, Self::Error> {
        let document = MdocIssuerSignedDocument::try_from(required(&value.document)?)?;
        let mobile_security_object =
            MobileSecurityObject::try_from(required(&value.mobile_security_object)?)?;
        Ok(Self {
            document,
            mobile_security_object,
        })
    }
}
