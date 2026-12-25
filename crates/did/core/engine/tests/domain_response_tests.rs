// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility and ownership tests for caller-supplied DID observations.

use identity_core_primitives::validate_json::JsonBoundaryError;
use reallyme_did_core::validate::DomainResponse;
use reallyme_ssi_proto::generated::proto::identity::did::legacy::v1::DomainResponseLegacyJson;
use reallyme_ssi_proto::generated::proto::identity::did::v1::{
    DomainResponse as ProtoResponse, DomainTxtRecords,
};
use zeroize::ZeroizeOnDrop;

#[test]
fn domain_response_preserves_legacy_json_bytes() -> Result<(), JsonBoundaryError> {
    let empty = r#"{"dns_txt":{},"wellknown":{}}"#;
    assert_eq!(
        serde_json::to_string(&DomainResponseLegacyJson::from(&DomainResponse::default()))
            .map_err(|_| JsonBoundaryError::invalid_document())?,
        empty
    );
    let missing = DomainResponse::try_from("{}")?;
    assert_eq!(
        serde_json::to_string(&DomainResponseLegacyJson::from(&missing))
            .map_err(|_| JsonBoundaryError::invalid_document())?,
        empty
    );

    let legacy = concat!(
        r#"{"dns_txt":{"_did.example.org":["did:me:example","é\\t"]},"#,
        r#""wellknown":{"https://example.org/.well-known/did-configuration.json":"{\"proof\":[]}"}}"#,
    );
    let response = DomainResponse::try_from(legacy)?;
    assert_eq!(
        serde_json::to_string(&DomainResponseLegacyJson::from(&response))
            .map_err(|_| JsonBoundaryError::invalid_document())?,
        legacy
    );
    let proto = ProtoResponse::from(&response);
    assert_eq!(proto.dns_txt.len(), 1);
    let roundtrip = DomainResponse::from(&proto);
    assert_eq!(
        serde_json::to_string(&DomainResponseLegacyJson::from(&roundtrip))
            .map_err(|_| JsonBoundaryError::invalid_document())?,
        legacy
    );
    assert!(!format!("{roundtrip:?}").contains("example.org"));
    assert!(!format!("{proto:?}").contains("example.org"));
    Ok(())
}

#[test]
fn domain_response_rejects_invalid_legacy_json_shapes() {
    for invalid in [
        r#"{"dns_txt":null}"#,
        r#"{"dns_txt":[]}"#,
        r#"{"dns_txt":{"_did.example.org":"did:me:example"}}"#,
        r#"{"dns_txt":{"_did.example.org":[false]}}"#,
        r#"{"wellknown":null}"#,
        r#"{"wellknown":{"https://example.org":{}}}"#,
        r#"{"wellknown":{"https://example.org":7}}"#,
        r#"{"dns_txt":{},"dns_txt":{}}"#,
    ] {
        assert!(DomainResponse::try_from(invalid).is_err());
    }
}

#[test]
fn domain_response_schema_and_adapter_own_wiping_storage() {
    fn assert_wiping_owner<T: ZeroizeOnDrop>() {}

    assert_wiping_owner::<DomainResponse>();
    assert_wiping_owner::<ProtoResponse>();
    assert_wiping_owner::<DomainTxtRecords>();
    assert_wiping_owner::<DomainResponseLegacyJson>();
}
