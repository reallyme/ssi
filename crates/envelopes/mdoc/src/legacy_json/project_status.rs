// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    from_optional, from_optional_octets, octets, optional, optional_octets, required, wire,
    MdocEnvelopeError,
};
use crate::{MdocIdentifierList, MdocStatus, MdocStatusExtension, MdocStatusList};

impl From<&MdocStatus> for wire::MdocStatus {
    fn from(source: &MdocStatus) -> Self {
        let mut result = Self::default();
        result.status_list = optional(source.status_list_ref());
        result.identifier_list = optional(source.identifier_list_ref());
        result.extensions = source.extensions().iter().map(From::from).collect();
        result
    }
}

impl TryFrom<&wire::MdocStatus> for MdocStatus {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocStatus) -> Result<Self, Self::Error> {
        let status_list = from_optional(&value.status_list)?;
        let identifier_list = from_optional(&value.identifier_list)?;
        let extensions = value
            .extensions
            .iter()
            .map(MdocStatusExtension::try_from)
            .collect::<Result<_, _>>()?;
        Self::from_parts(status_list, identifier_list, extensions)
    }
}

impl From<&MdocStatusExtension> for wire::MdocStatusExtension {
    fn from(source: &MdocStatusExtension) -> Self {
        let mut result = Self::default();
        result.name = source.name().to_owned().into();
        result.value_cbor = octets(source.value_cbor());
        result
    }
}

impl TryFrom<&wire::MdocStatusExtension> for MdocStatusExtension {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocStatusExtension) -> Result<Self, Self::Error> {
        let bytes = required(&value.value_cbor)?;
        Self::new(value.name.to_string(), bytes.value.to_vec())
    }
}

impl From<&MdocStatusList> for wire::MdocStatusList {
    fn from(source: &MdocStatusList) -> Self {
        let mut result = Self::default();
        result.index = source.index();
        result.uri = source.uri().to_owned().into();
        result.certificate = optional_octets(source.certificate_der());
        result.extensions = source.extensions().iter().map(From::from).collect();
        result
    }
}

impl TryFrom<&wire::MdocStatusList> for MdocStatusList {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocStatusList) -> Result<Self, Self::Error> {
        let extensions = value
            .extensions
            .iter()
            .map(MdocStatusExtension::try_from)
            .collect::<Result<_, _>>()?;
        Self::new_with_extensions(
            value.index,
            value.uri.to_string(),
            from_optional_octets(&value.certificate),
            extensions,
        )
    }
}

impl From<&MdocIdentifierList> for wire::MdocIdentifierList {
    fn from(source: &MdocIdentifierList) -> Self {
        let mut result = Self::default();
        result.identifier = octets(source.identifier());
        result.uri = source.uri().to_owned().into();
        result.certificate = optional_octets(source.certificate_der());
        result.extensions = source.extensions().iter().map(From::from).collect();
        result
    }
}

impl TryFrom<&wire::MdocIdentifierList> for MdocIdentifierList {
    type Error = MdocEnvelopeError;

    fn try_from(value: &wire::MdocIdentifierList) -> Result<Self, Self::Error> {
        let identifier = required(&value.identifier)?;
        let extensions = value
            .extensions
            .iter()
            .map(MdocStatusExtension::try_from)
            .collect::<Result<_, _>>()?;
        Self::new_with_extensions(
            identifier.value.to_vec(),
            value.uri.to_string(),
            from_optional_octets(&value.certificate),
            extensions,
        )
    }
}
