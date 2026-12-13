// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional, from_optional_octets, message, octets, optional, optional_octets, required,
    wire, MdocJsonErrorReason, Projection,
};
use crate::issue::{IssuedMdoc, MdocElement, MdocIssueConfig};
use crate::{MdocIssuerSignedDocument, MobileSecurityObject, ValidityInfo};

impl Projection for MdocIssueConfig {
    type Wire = wire::MdocIssueConfig;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.doc_type = self.doc_type.clone().into();
        result.validity = message(&self.validity);
        result.device_key_cose_key_cbor = octets(&self.device_key_cose_key_cbor);
        result.include_namespaces = self.include_namespaces;
        result.digest_algorithm = self.digest_algorithm.clone().into();
        result.digest_id_per_namespace = self.digest_id_per_namespace;
        result.status = optional(self.status.as_ref());
        result.key_authorizations = optional(self.key_authorizations.as_ref());
        result.key_info_cbor = optional_octets(self.key_info_cbor.as_deref());
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let key = required(&value.device_key_cose_key_cbor)?;
        let validity = ValidityInfo::from_wire(required(&value.validity)?)?;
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
json_adapter!(MdocIssueConfig);

impl Projection for MdocElement {
    type Wire = wire::MdocElement;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.namespace = self.namespace.clone().into();
        result.element_identifier = self.element_identifier.clone().into();
        result.element_value_cbor = octets(&self.element_value_cbor);
        result.random = octets(&self.random);
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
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
json_adapter!(MdocElement);

impl Projection for IssuedMdoc {
    type Wire = wire::IssuedMdoc;
    fn to_wire(&self) -> Self::Wire {
        Self::Wire::default()
            .with_document(self.document.to_wire())
            .with_mobile_security_object(self.mobile_security_object.to_wire())
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let document = MdocIssuerSignedDocument::from_wire(required(&value.document)?)?;
        let mobile_security_object =
            MobileSecurityObject::from_wire(required(&value.mobile_security_object)?)?;
        Ok(Self {
            document,
            mobile_security_object,
        })
    }
}
json_adapter!(IssuedMdoc);
