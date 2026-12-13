// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional, from_optional_octets, octets, optional, optional_octets, required, wire,
    MdocJsonErrorReason, Projection,
};
use crate::{MdocIdentifierList, MdocStatus, MdocStatusExtension, MdocStatusList};

impl Projection for MdocStatus {
    type Wire = wire::MdocStatus;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.status_list = optional(self.status_list_ref());
        result.identifier_list = optional(self.identifier_list_ref());
        result.extensions = self.extensions().iter().map(Projection::to_wire).collect();
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let status_list = from_optional(&value.status_list)?;
        let identifier_list = from_optional(&value.identifier_list)?;
        let extensions = value
            .extensions
            .iter()
            .map(MdocStatusExtension::from_wire)
            .collect::<Result<_, _>>()?;
        Ok(Self::from_parts(status_list, identifier_list, extensions)?)
    }
}
json_adapter!(MdocStatus);

impl Projection for MdocStatusExtension {
    type Wire = wire::MdocStatusExtension;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.name = self.name().to_owned().into();
        result.value_cbor = octets(self.value_cbor());
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let bytes = required(&value.value_cbor)?;
        Ok(Self::new(value.name.to_string(), bytes.value.to_vec())?)
    }
}
json_adapter!(MdocStatusExtension);

impl Projection for MdocStatusList {
    type Wire = wire::MdocStatusList;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.index = self.index();
        result.uri = self.uri().to_owned().into();
        result.certificate = optional_octets(self.certificate_der());
        result.extensions = self.extensions().iter().map(Projection::to_wire).collect();
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let extensions = value
            .extensions
            .iter()
            .map(MdocStatusExtension::from_wire)
            .collect::<Result<_, _>>()?;
        Ok(Self::new_with_extensions(
            value.index,
            value.uri.to_string(),
            from_optional_octets(&value.certificate),
            extensions,
        )?)
    }
}
json_adapter!(MdocStatusList);

impl Projection for MdocIdentifierList {
    type Wire = wire::MdocIdentifierList;
    fn to_wire(&self) -> Self::Wire {
        let mut result = Self::Wire::default();
        result.identifier = octets(self.identifier());
        result.uri = self.uri().to_owned().into();
        result.certificate = optional_octets(self.certificate_der());
        result.extensions = self.extensions().iter().map(Projection::to_wire).collect();
        result
    }
    fn from_wire(value: &Self::Wire) -> Result<Self, MdocJsonErrorReason> {
        let identifier = required(&value.identifier)?;
        let extensions = value
            .extensions
            .iter()
            .map(MdocStatusExtension::from_wire)
            .collect::<Result<_, _>>()?;
        Ok(Self::new_with_extensions(
            identifier.value.to_vec(),
            value.uri.to_string(),
            from_optional_octets(&value.certificate),
            extensions,
        )?)
    }
}
json_adapter!(MdocIdentifierList);
