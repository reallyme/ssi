// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MdocEnvelopeError, MdocInvalidInputReason};

pub(crate) fn validate_presented_device_key_authorizations(
    authorizations: Option<&crate::DeviceKeyAuthorizations>,
    device_name_spaces_cbor: &[u8],
) -> Result<(), MdocEnvelopeError> {
    let namespaces =
        crate::cbor::cbor_bytes_to_value(device_name_spaces_cbor).map_err(|source| {
            MdocEnvelopeError::from_component(source, {
                MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceNameSpaces)
            })
        })?;
    let namespace_entries =
        crate::cbor::expect_map(&namespaces, MdocInvalidInputReason::InvalidDeviceNameSpaces)?;
    authorize_device_namespace_entries(authorizations, namespace_entries)
}

fn authorize_device_namespace_entries(
    authorizations: Option<&crate::DeviceKeyAuthorizations>,
    namespace_entries: &[(ciborium::value::Value, ciborium::value::Value)],
) -> Result<(), MdocEnvelopeError> {
    let Some(authorizations) = authorizations else {
        return if namespace_entries.is_empty() {
            Ok(())
        } else {
            Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidDeviceAuthentication,
            ))
        };
    };
    crate::validate_device_key_authorizations::validate_device_key_authorizations(authorizations)?;
    for (namespace, elements) in namespace_entries {
        let ciborium::value::Value::Text(namespace) = namespace else {
            return Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::InvalidDeviceNameSpaces,
            ));
        };
        let authorized_elements =
            match device_namespace_grant(&authorizations.name_spaces, namespace, |name| {
                authorizations.data_elements.get(name).map(Vec::as_slice)
            }) {
                Some(DeviceNamespaceGrant::All) => continue,
                Some(DeviceNamespaceGrant::Elements(elements)) => elements,
                None => {
                    return Err(MdocEnvelopeError::InvalidInput(
                        MdocInvalidInputReason::InvalidDeviceAuthentication,
                    ))
                }
            };
        let elements =
            crate::cbor::expect_map(elements, MdocInvalidInputReason::InvalidDeviceNameSpaces)?;
        for (element, _) in elements {
            let ciborium::value::Value::Text(element) = element else {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceNameSpaces,
                ));
            };
            if !device_element_allowed(authorized_elements, element) {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceAuthentication,
                ));
            }
        }
    }
    Ok(())
}

#[non_exhaustive]
pub(crate) enum DeviceNamespaceGrant<'a> {
    All,
    Elements(&'a [String]),
}

pub(crate) fn device_namespace_grant<'a>(
    whole_namespaces: &[String],
    namespace: &str,
    allowed_elements: impl FnOnce(&str) -> Option<&'a [String]>,
) -> Option<DeviceNamespaceGrant<'a>> {
    if whole_namespaces
        .iter()
        .any(|authorized| authorized == namespace)
    {
        Some(DeviceNamespaceGrant::All)
    } else {
        allowed_elements(namespace).map(DeviceNamespaceGrant::Elements)
    }
}

pub(crate) fn device_element_allowed(elements: &[String], element: &str) -> bool {
    elements.iter().any(|authorized| authorized == element)
}
