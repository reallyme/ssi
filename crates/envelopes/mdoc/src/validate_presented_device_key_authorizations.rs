// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MdocEnvelopeError, MdocInvalidInputReason};

pub(crate) fn validate_presented_device_key_authorizations(
    authorizations: Option<&crate::DeviceKeyAuthorizations>,
    device_name_spaces_cbor: &[u8],
) -> Result<(), MdocEnvelopeError> {
    let namespaces = crate::cbor::cbor_bytes_to_value(device_name_spaces_cbor).map_err(|_| {
        MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceNameSpaces)
    })?;
    let namespace_entries =
        crate::cbor::expect_map(&namespaces, MdocInvalidInputReason::InvalidDeviceNameSpaces)?;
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
        if authorizations
            .name_spaces
            .iter()
            .any(|authorized| authorized == namespace)
        {
            continue;
        }
        let authorized_elements =
            authorizations
                .data_elements
                .get(namespace)
                .ok_or(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceAuthentication,
                ))?;
        let elements =
            crate::cbor::expect_map(elements, MdocInvalidInputReason::InvalidDeviceNameSpaces)?;
        for (element, _) in elements {
            let ciborium::value::Value::Text(element) = element else {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceNameSpaces,
                ));
            };
            if !authorized_elements
                .iter()
                .any(|authorized| authorized == element)
            {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceAuthentication,
                ));
            }
        }
    }
    Ok(())
}
