// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON compatibility vectors captured before the generated projection migration.

#![cfg(feature = "mdoc-crypto")]
#![allow(clippy::unwrap_used)]

use reallyme_mdoc::issue::{IssuedMdoc, MdocElement, MdocIssueConfig};
use reallyme_mdoc::present::{BuildMdocDeviceResponseInput, IssuerNamespaceSelection};
use reallyme_mdoc::{
    DeviceKeyAuthorizations, DeviceKeyInfo, IssuerSigned, IssuerSignedItem, IssuerSignedItemBytes,
    MdocDeviceDocument, MdocDeviceResponse, MdocDeviceSigned, MdocIdentifierList,
    MdocIssuerSignedDocument, MdocStatus, MdocStatusExtension, MdocStatusList,
    MobileSecurityObject, ValidityInfo,
};
use reallyme_ssi_proto::generated::legacy_mdoc as wire;

fn round_trip<T, W>(expected: &str)
where
    W: serde::Serialize + serde::de::DeserializeOwned + for<'a> From<&'a T>,
    T: for<'a> TryFrom<&'a W, Error = reallyme_mdoc::MdocEnvelopeError>,
{
    let record: W = serde_json::from_str(expected).unwrap();
    let value = T::try_from(&record).unwrap();
    assert_eq!(serde_json::to_string(&W::from(&value)).unwrap(), expected);
}

#[test]
fn issuer_signed_item_json_matches_baseline() {
    round_trip::<IssuerSignedItem, wire::IssuerSignedItem>(
        r###"{"digest_id":2147483647,"random":[0,255],"element_identifier":"é\\\"","element_value_cbor":[246]}"###,
    );
}

#[test]
fn issuer_signed_item_bytes_json_matches_baseline() {
    round_trip::<IssuerSignedItemBytes, wire::IssuerSignedItemBytes>(
        r###"{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}"###,
    );
}

#[test]
fn validity_info_json_matches_baseline() {
    round_trip::<ValidityInfo, wire::ValidityInfo>(
        r###"{"signed":1,"valid_from":2,"valid_until":3,"expected_update":4}"###,
    );
}

#[test]
fn device_key_info_json_matches_baseline() {
    round_trip::<DeviceKeyInfo, wire::DeviceKeyInfo>(
        r###"{"device_key_cose_key_cbor":[0,255],"key_authorizations":{"name_spaces":["org.example","é\\\""],"data_elements":{"a":["first","second"],"z":[]}},"key_info_cbor":[160]}"###,
    );
}

#[test]
fn device_key_authorizations_json_matches_baseline() {
    round_trip::<DeviceKeyAuthorizations, wire::DeviceKeyAuthorizations>(
        r###"{"name_spaces":["org.example","é\\\""],"data_elements":{"a":["first","second"],"z":[]}}"###,
    );
}

#[test]
fn mobile_security_object_json_matches_baseline() {
    round_trip::<MobileSecurityObject, wire::MobileSecurityObject>(
        r###"{"version":"1.0","digest_algorithm":"SHA-256","doc_type":"org.example","validity_info":{"signed":1,"valid_from":2,"valid_until":3,"expected_update":4},"device_key_info":{"device_key_cose_key_cbor":[0,255],"key_authorizations":{"name_spaces":["org.example","é\\\""],"data_elements":{"a":["first","second"],"z":[]}},"key_info_cbor":[160]},"value_digests":{"a":{"1":[1,2],"11":[3]},"z":{"2":[255]}},"status":{"status_list":{"idx":1,"uri":"https://example.org/status","certificate":[1,255],"extensions":[{"name":"future","value_cbor":[246]}]},"identifier_list":{"id":[0,255],"uri":"https://example.org/identifiers","certificate":null}}}"###,
    );
}

#[test]
fn issuer_signed_json_matches_baseline() {
    round_trip::<IssuerSigned, wire::IssuerSigned>(
        r###"{"name_spaces":{"a":[{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}],"z":[]},"issuer_auth":[210,1]}"###,
    );
}

#[test]
fn mdoc_issuer_signed_document_json_matches_baseline() {
    round_trip::<MdocIssuerSignedDocument, wire::MdocIssuerSignedDocument>(
        r###"{"doc_type":"org.example","issuer_signed":{"name_spaces":{"a":[{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}],"z":[]},"issuer_auth":[210,1]}}"###,
    );
}

#[test]
fn mdoc_device_response_json_matches_baseline() {
    round_trip::<MdocDeviceResponse, wire::MdocDeviceResponse>(
        r###"{"version":"1.0","documents":[{"doc_type":"org.example","issuer_signed":{"doc_type":"org.example","issuer_signed":{"name_spaces":{"a":[{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}],"z":[]},"issuer_auth":[210,1]}},"device_signed":{"name_spaces_cbor":[160],"device_auth":[210]}}],"status":0}"###,
    );
}

#[test]
fn mdoc_device_document_json_matches_baseline() {
    round_trip::<MdocDeviceDocument, wire::MdocDeviceDocument>(
        r###"{"doc_type":"org.example","issuer_signed":{"doc_type":"org.example","issuer_signed":{"name_spaces":{"a":[{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}],"z":[]},"issuer_auth":[210,1]}},"device_signed":{"name_spaces_cbor":[160],"device_auth":[210]}}"###,
    );
}

#[test]
fn mdoc_device_signed_json_matches_baseline() {
    round_trip::<MdocDeviceSigned, wire::MdocDeviceSigned>(
        r###"{"name_spaces_cbor":[160],"device_auth":[210]}"###,
    );
}

#[test]
fn mdoc_issue_config_json_matches_baseline() {
    round_trip::<MdocIssueConfig, wire::MdocIssueConfig>(
        r###"{"doc_type":"org.example","validity":{"signed":1,"valid_from":2,"valid_until":3,"expected_update":4},"device_key_cose_key_cbor":[160],"include_namespaces":true,"digest_algorithm":"SHA-384","digest_id_per_namespace":false,"status":{"status_list":{"idx":1,"uri":"https://example.org/status","certificate":[1,255],"extensions":[{"name":"future","value_cbor":[246]}]},"identifier_list":{"id":[0,255],"uri":"https://example.org/identifiers","certificate":null}},"key_authorizations":{"name_spaces":["org.example","é\\\""],"data_elements":{"a":["first","second"],"z":[]}},"key_info_cbor":[160]}"###,
    );
}

#[test]
fn mdoc_element_json_matches_baseline() {
    round_trip::<MdocElement, wire::MdocElement>(
        r###"{"namespace":"org.example","element_identifier":"first","element_value_cbor":[246],"random":[0,255]}"###,
    );
}

#[test]
fn issued_mdoc_json_matches_baseline() {
    round_trip::<IssuedMdoc, wire::IssuedMdoc>(
        r###"{"document":{"doc_type":"org.example","issuer_signed":{"name_spaces":{"a":[{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}],"z":[]},"issuer_auth":[210,1]}},"mobile_security_object":{"version":"1.0","digest_algorithm":"SHA-256","doc_type":"org.example","validity_info":{"signed":1,"valid_from":2,"valid_until":3,"expected_update":4},"device_key_info":{"device_key_cose_key_cbor":[0,255],"key_authorizations":{"name_spaces":["org.example","é\\\""],"data_elements":{"a":["first","second"],"z":[]}},"key_info_cbor":[160]},"value_digests":{"a":{"1":[1,2],"11":[3]},"z":{"2":[255]}},"status":{"status_list":{"idx":1,"uri":"https://example.org/status","certificate":[1,255],"extensions":[{"name":"future","value_cbor":[246]}]},"identifier_list":{"id":[0,255],"uri":"https://example.org/identifiers","certificate":null}}}}"###,
    );
}

#[test]
fn issuer_namespace_selection_json_matches_baseline() {
    round_trip::<IssuerNamespaceSelection, wire::IssuerNamespaceSelection>(
        r###"{"namespace":"org.example","element_identifiers":["first","é\\\""]}"###,
    );
}

#[test]
fn build_mdoc_device_response_input_json_matches_baseline() {
    round_trip::<BuildMdocDeviceResponseInput, wire::BuildMdocDeviceResponseInput>(
        r###"{"issuer_signed":{"doc_type":"org.example","issuer_signed":{"name_spaces":{"a":[{"tag":24,"bstr":[160],"received_cbor":[216,24,65,160]}],"z":[]},"issuer_auth":[210,1]}},"session_transcript_cbor":[246],"device_name_spaces_cbor":[160],"issuer_namespaces":[{"namespace":"org.example","element_identifiers":["first","é\\\""]}]}"###,
    );
}

#[test]
fn mdoc_status_json_matches_baseline() {
    round_trip::<MdocStatus, wire::MdocStatus>(
        r###"{"status_list":{"idx":1,"uri":"https://example.org/status","certificate":[1,255],"extensions":[{"name":"future","value_cbor":[246]}]},"identifier_list":{"id":[0,255],"uri":"https://example.org/identifiers","certificate":null}}"###,
    );
}

#[test]
fn mdoc_status_extension_json_matches_baseline() {
    round_trip::<MdocStatusExtension, wire::MdocStatusExtension>(
        r###"{"name":"future","value_cbor":[246]}"###,
    );
}

#[test]
fn mdoc_status_list_json_matches_baseline() {
    round_trip::<MdocStatusList, wire::MdocStatusList>(
        r###"{"idx":1,"uri":"https://example.org/status","certificate":[1,255],"extensions":[{"name":"future","value_cbor":[246]}]}"###,
    );
}

#[test]
fn mdoc_identifier_list_json_matches_baseline() {
    round_trip::<MdocIdentifierList, wire::MdocIdentifierList>(
        r###"{"id":[0,255],"uri":"https://example.org/identifiers","certificate":null}"###,
    );
}

#[test]
fn absent_and_present_empty_fields_keep_their_legacy_distinctions() {
    round_trip::<IssuerSignedItemBytes, wire::IssuerSignedItemBytes>(r#"{"tag":24,"bstr":[]}"#);
    round_trip::<ValidityInfo, wire::ValidityInfo>(
        r#"{"signed":0,"valid_from":0,"valid_until":0}"#,
    );
    round_trip::<IssuerSigned, wire::IssuerSigned>(r#"{"issuer_auth":[]}"#);
    round_trip::<IssuerSigned, wire::IssuerSigned>(r#"{"name_spaces":{},"issuer_auth":[]}"#);
    round_trip::<DeviceKeyInfo, wire::DeviceKeyInfo>(
        r#"{"device_key_cose_key_cbor":[],"key_authorizations":null,"key_info_cbor":null}"#,
    );
    round_trip::<DeviceKeyInfo, wire::DeviceKeyInfo>(
        r#"{"device_key_cose_key_cbor":[],"key_authorizations":null,"key_info_cbor":[]}"#,
    );
}

#[test]
fn required_nested_fields_reject_null_and_missing_values() {
    for json in [
        r#"{"digest_id":0,"random":null,"element_identifier":"name","element_value_cbor":[]}"#,
        r#"{"digest_id":0,"random":[],"element_identifier":null,"element_value_cbor":[]}"#,
        r#"{"digest_id":0,"random":[],"element_identifier":"name","element_value_cbor":null}"#,
        r#"{"digest_id":0,"element_identifier":"name","element_value_cbor":[]}"#,
        r#"{"digest_id":0,"random":[],"element_identifier":"name"}"#,
        r#"{"digest_id":0,"random":[],"element_identifier":"name","element_value_cbor":[256]}"#,
    ] {
        assert!(serde_json::from_str::<wire::IssuerSignedItem>(json)
            .map_err(|_| ())
            .and_then(|record| IssuerSignedItem::try_from(&record).map_err(|_| ()))
            .is_err());
    }
    for json in [
        r#"{"doc_type":"example","issuer_signed":null}"#,
        r#"{"doc_type":"example"}"#,
        r#"{"doc_type":"example","issuer_signed":{"issuer_auth":null}}"#,
        r#"{"doc_type":"example","issuer_signed":{"name_spaces":{"a":[{"tag":24,"bstr":null}]},"issuer_auth":[]}}"#,
    ] {
        assert!(serde_json::from_str::<wire::MdocIssuerSignedDocument>(json)
            .map_err(|_| ())
            .and_then(|record| MdocIssuerSignedDocument::try_from(&record).map_err(|_| ()))
            .is_err());
    }
    assert!(serde_json::from_str::<wire::DeviceKeyAuthorizations>(
        r#"{"name_spaces":[],"data_elements":{"a":null}}"#,
    )
    .map_err(|_| ())
    .and_then(|record| DeviceKeyAuthorizations::try_from(&record).map_err(|_| ()))
    .is_err());
}

#[test]
fn duplicate_fields_still_fail_and_unknown_members_still_remain_compatible() {
    assert!(serde_json::from_str::<wire::IssuerSignedItemBytes>(
        r#"{"tag":24,"bstr":[],"tag":24}"#,
    )
    .map_err(|_| ())
    .and_then(|record| IssuerSignedItemBytes::try_from(&record).map_err(|_| ()))
    .is_err());
    assert!(serde_json::from_str::<wire::MdocStatusList>(
        r#"{"idx":1,"uri":"https://example.org/list","idx":2}"#,
    )
    .map_err(|_| ())
    .and_then(|record| MdocStatusList::try_from(&record).map_err(|_| ()))
    .is_err());
    let value: IssuerSignedItemBytes = serde_json::from_str::<wire::IssuerSignedItemBytes>(
        r#"{"tag":24,"bstr":[],"future":{"nested":[1,true,null]}}"#,
    )
    .map_err(|_| ())
    .and_then(|record| IssuerSignedItemBytes::try_from(&record).map_err(|_| ()))
    .unwrap();
    assert_eq!(
        serde_json::to_string(&wire::IssuerSignedItemBytes::from(&value)).unwrap(),
        r#"{"tag":24,"bstr":[]}"#
    );
}

#[test]
fn generated_adapters_preserve_status_validation_and_limits() {
    for json in [
        r#"{}"#,
        r#"{"status_list":{"idx":9223372036854775808,"uri":"https://example.org/list"}}"#,
        r#"{"identifier_list":{"id":[],"uri":"https://example.org/list"}}"#,
        r#"{"status_list":{"idx":0,"uri":"relative/path"}}"#,
        r#"{"status_list":{"idx":0,"uri":"https://example.org/list","certificate":[]}}"#,
        r#"{"extensions":[{"name":"status_list","value_cbor":[246]}]}"#,
        r#"{"extensions":[{"name":"future","value_cbor":[255]}]}"#,
    ] {
        assert!(serde_json::from_str::<wire::MdocStatus>(json)
            .map_err(|_| ())
            .and_then(|record| MdocStatus::try_from(&record).map_err(|_| ()))
            .is_err());
    }
    let uri = "a".repeat(reallyme_mdoc::MAX_MDOC_STATUS_URI_BYTES);
    let json = format!(r#"{{"idx":0,"uri":"https://example.org/{uri}"}}"#);
    assert!(serde_json::from_str::<wire::MdocStatusList>(&json)
        .map_err(|_| ())
        .and_then(|record| MdocStatusList::try_from(&record).map_err(|_| ()))
        .is_err());
    let identifiers = vec![1_u8; reallyme_mdoc::MAX_MDOC_STATUS_IDENTIFIER_BYTES + 1];
    let json = serde_json::json!({"id": identifiers, "uri": "https://example.org/list"});
    assert!(serde_json::from_value::<wire::MdocIdentifierList>(json)
        .map_err(|_| ())
        .and_then(|record| MdocIdentifierList::try_from(&record).map_err(|_| ()))
        .is_err());
}
