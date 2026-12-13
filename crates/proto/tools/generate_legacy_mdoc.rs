// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configure guarded bindings for the existing mdoc JSON compatibility surface.

const PACKAGE: &str = ".identity.credential.mdoc.legacy.v1";

pub(super) fn configure(mut config: buffa_build::Config) -> buffa_build::Config {
    config = config
        .zeroize_in(&[PACKAGE])
        .borrowed_views_only_in(&[PACKAGE])
        .string_type_custom_in("crate::GuardedJsonString", &[PACKAGE])
        .bytes_type_custom_in("crate::GuardedBytes", &[PACKAGE])
        .message_attribute(
            PACKAGE,
            "#[derive(::serde::Serialize, ::serde::Deserialize)]",
        );

    // These single-field schema messages project the original scalar/list/map
    // representations without introducing wrapper objects into legacy JSON.
    for name in [
        "Octets",
        "TextList",
        "IssuerItemList",
        "IssuerNameSpaces",
        "DigestMap",
        "ValueDigests",
        "ElementAuthorizations",
        "NamespaceSelections",
    ] {
        config = config.message_attribute(format!("{PACKAGE}.{name}"), "#[serde(transparent)]");
    }
    config = config.field_attribute(
        format!("{PACKAGE}.Octets.value"),
        "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_octets\", deserialize_with = \"crate::legacy_policy_operand::deserialize_octets\")]",
    );

    // Required nested objects/byte arrays must reject null, just as the Rust
    // records did. Optional message fields retain null and missing separately
    // from present empty arrays/maps through MessageField presence.
    for field in [
        "IssuerSignedItem.random",
        "IssuerSignedItem.element_value_cbor",
        "IssuerSignedItemBytes.bstr",
        "DeviceKeyInfo.device_key_cose_key_cbor",
        "DeviceKeyAuthorizations.data_elements",
        "MobileSecurityObject.validity_info",
        "MobileSecurityObject.device_key_info",
        "MobileSecurityObject.value_digests",
        "IssuerSigned.issuer_auth",
        "MdocIssuerSignedDocument.issuer_signed",
        "MdocDeviceDocument.issuer_signed",
        "MdocDeviceDocument.device_signed",
        "MdocDeviceSigned.name_spaces_cbor",
        "MdocDeviceSigned.device_auth",
        "MdocIssueConfig.validity",
        "MdocIssueConfig.device_key_cose_key_cbor",
        "MdocElement.element_value_cbor",
        "MdocElement.random",
        "IssuedMdoc.document",
        "IssuedMdoc.mobile_security_object",
        "BuildMdocDeviceResponseInput.issuer_signed",
        "BuildMdocDeviceResponseInput.session_transcript_cbor",
        "MdocStatusExtension.value_cbor",
        "MdocIdentifierList.identifier",
    ] {
        config = config.field_attribute(
            format!("{PACKAGE}.{field}"),
            "#[serde(deserialize_with = \"crate::legacy_present::deserialize_message\")]",
        );
    }
    for field in [
        "IssuerSignedItemBytes.received_cbor",
        "DeviceKeyInfo.key_authorizations",
        "DeviceKeyInfo.key_info_cbor",
        "MobileSecurityObject.status",
        "IssuerSigned.name_spaces",
        "MdocIssueConfig.status",
        "MdocIssueConfig.key_authorizations",
        "MdocIssueConfig.key_info_cbor",
        "BuildMdocDeviceResponseInput.device_name_spaces_cbor",
        "BuildMdocDeviceResponseInput.issuer_namespaces",
        "MdocStatus.status_list",
        "MdocStatus.identifier_list",
        "MdocStatusList.certificate",
        "MdocIdentifierList.certificate",
    ] {
        config = config.field_attribute(format!("{PACKAGE}.{field}"), "#[serde(default)]");
    }
    for field in [
        "IssuerSignedItemBytes.received_cbor",
        "MobileSecurityObject.status",
        "IssuerSigned.name_spaces",
        "BuildMdocDeviceResponseInput.device_name_spaces_cbor",
        "BuildMdocDeviceResponseInput.issuer_namespaces",
        "MdocStatus.status_list",
        "MdocStatus.identifier_list",
    ] {
        config = config.field_attribute(
            format!("{PACKAGE}.{field}"),
            "#[serde(skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
        );
    }
    config = config.field_attribute(
        format!("{PACKAGE}.ValidityInfo.expected_update"),
        "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
    );
    for name in ["MdocStatus", "MdocStatusList", "MdocIdentifierList"] {
        config = config.field_attribute(
            format!("{PACKAGE}.{name}.extensions"),
            "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_empty_vec\")]",
        );
    }
    config
        .field_attribute(
            format!("{PACKAGE}.MdocStatusList.index"),
            "#[serde(rename = \"idx\")]",
        )
        .field_attribute(
            format!("{PACKAGE}.MdocIdentifierList.identifier"),
            "#[serde(rename = \"id\")]",
        )
}
