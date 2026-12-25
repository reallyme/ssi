// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_mso_status::{
    validate_certificate, validate_extension, validate_extensions, validate_identifier,
    validate_index, validate_uri,
};
use crate::{MdocEnvelopeError, MdocInvalidInputReason};
use zeroize::Zeroize;

include!("generated/mso_status_symbols_api.rs");

const STATUS_EXTENSION_RESERVED_NAMES: &[&str] = &["status_list", "identifier_list"];
const STATUS_LIST_EXTENSION_RESERVED_NAMES: &[&str] = &["idx", "uri", "certificate"];
const IDENTIFIER_LIST_EXTENSION_RESERVED_NAMES: &[&str] = &["id", "uri", "certificate"];

include!("generated/mso_status_models_api.rs");

include!("generated/mso_status_methods_api.rs");

impl MdocStatus {
    fn new_impl(
        status_list: Option<MdocStatusList>,
        identifier_list: Option<MdocIdentifierList>,
    ) -> Result<Self, MdocEnvelopeError> {
        Self::from_parts(status_list, identifier_list, Vec::new())
    }

    fn status_list_impl(status_list: MdocStatusList) -> Self {
        Self {
            status_list: Some(status_list),
            identifier_list: None,
            extensions: Vec::new(),
        }
    }

    fn identifier_list_impl(identifier_list: MdocIdentifierList) -> Self {
        Self {
            status_list: None,
            identifier_list: Some(identifier_list),
            extensions: Vec::new(),
        }
    }

    const fn status_list_ref_impl(&self) -> Option<&MdocStatusList> {
        self.status_list.as_ref()
    }

    const fn identifier_list_ref_impl(&self) -> Option<&MdocIdentifierList> {
        self.identifier_list.as_ref()
    }

    fn extensions_impl(&self) -> &[MdocStatusExtension] {
        &self.extensions
    }

    pub(crate) fn from_parts(
        status_list: Option<MdocStatusList>,
        identifier_list: Option<MdocIdentifierList>,
        extensions: Vec<MdocStatusExtension>,
    ) -> Result<Self, MdocEnvelopeError> {
        if status_list.is_none() && identifier_list.is_none() && extensions.is_empty() {
            return Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::UnknownMsoStatusMechanism,
            ));
        }
        validate_extensions(&extensions, STATUS_EXTENSION_RESERVED_NAMES)?;
        Ok(Self {
            status_list,
            identifier_list,
            extensions,
        })
    }

    #[cfg(feature = "mdoc-crypto")]
    pub(crate) fn validate(&self) -> Result<(), MdocEnvelopeError> {
        if let Some(status) = &self.status_list {
            status.validate()?;
        }
        if let Some(status) = &self.identifier_list {
            status.validate()?;
        }
        validate_extensions(&self.extensions, STATUS_EXTENSION_RESERVED_NAMES)
    }
}

include!("generated/mso_status_evidence_api.rs");

impl MdocStatusExtension {
    pub(crate) fn new(name: String, value_cbor: Vec<u8>) -> Result<Self, MdocEnvelopeError> {
        let extension = Self { name, value_cbor };
        validate_extension(&extension)?;
        Ok(extension)
    }

    fn name_impl(&self) -> &str {
        &self.name
    }

    fn value_cbor_impl(&self) -> &[u8] {
        &self.value_cbor
    }
}

impl MdocStatusList {
    fn new_impl(
        index: u64,
        uri: String,
        certificate: Option<Vec<u8>>,
    ) -> Result<Self, MdocEnvelopeError> {
        Self::new_with_extensions(index, uri, certificate, Vec::new())
    }

    pub(crate) fn new_with_extensions(
        index: u64,
        uri: String,
        certificate: Option<Vec<u8>>,
        extensions: Vec<MdocStatusExtension>,
    ) -> Result<Self, MdocEnvelopeError> {
        let value = Self {
            index,
            uri,
            certificate,
            extensions,
        };
        // Own every identifying field before validation can return an error.
        value.validate()?;
        Ok(value)
    }

    const fn index_impl(&self) -> u64 {
        self.index
    }

    fn uri_impl(&self) -> &str {
        &self.uri
    }

    fn certificate_der_impl(&self) -> Option<&[u8]> {
        self.certificate.as_deref()
    }

    fn extensions_impl(&self) -> &[MdocStatusExtension] {
        &self.extensions
    }

    fn validate(&self) -> Result<(), MdocEnvelopeError> {
        validate_index(self.index)?;
        validate_uri(&self.uri)?;
        validate_certificate(self.certificate.as_deref())?;
        validate_extensions(&self.extensions, STATUS_LIST_EXTENSION_RESERVED_NAMES)
    }
}

impl MdocIdentifierList {
    fn new_impl(
        identifier: Vec<u8>,
        uri: String,
        certificate: Option<Vec<u8>>,
    ) -> Result<Self, MdocEnvelopeError> {
        Self::new_with_extensions(identifier, uri, certificate, Vec::new())
    }

    pub(crate) fn new_with_extensions(
        identifier: Vec<u8>,
        uri: String,
        certificate: Option<Vec<u8>>,
        extensions: Vec<MdocStatusExtension>,
    ) -> Result<Self, MdocEnvelopeError> {
        let value = Self {
            identifier,
            uri,
            certificate,
            extensions,
        };
        value.validate()?;
        Ok(value)
    }

    fn identifier_impl(&self) -> &[u8] {
        &self.identifier
    }

    fn uri_impl(&self) -> &str {
        &self.uri
    }

    fn certificate_der_impl(&self) -> Option<&[u8]> {
        self.certificate.as_deref()
    }

    fn extensions_impl(&self) -> &[MdocStatusExtension] {
        &self.extensions
    }

    fn validate(&self) -> Result<(), MdocEnvelopeError> {
        validate_identifier(&self.identifier)?;
        validate_uri(&self.uri)?;
        validate_certificate(self.certificate.as_deref())?;
        validate_extensions(&self.extensions, IDENTIFIER_LIST_EXTENSION_RESERVED_NAMES)
    }
}
