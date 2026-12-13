// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use core::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};

use buffa::Message;
use zeroize::Zeroizing;

use crate::{
    MetadataConnectionEvidence, MetadataFetchRequest, MetadataFetchResponse, MetadataFetcher,
    OauthResult, Reason,
};

use super::{
    list_subordinates, ListFederationSubordinates, ListedFederationSubordinates,
    MAX_LISTED_ENTITIES,
};

const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14));
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const ENDPOINT: &str = "https://authority.example:8443/fed/a%2Fb?region=north";

struct Transport<'a> {
    expected_url: &'a str,
    status: u16,
    media_type: &'a str,
    body: &'a [u8],
    peer: IpAddr,
    resolved: Cell<bool>,
}

impl<'a> Transport<'a> {
    fn new(expected_url: &'a str, body: &'a [u8]) -> Self {
        Self {
            expected_url,
            status: 200,
            media_type: "application/json",
            body,
            peer: PUBLIC,
            resolved: Cell::new(false),
        }
    }
}

impl MetadataFetcher for Transport<'_> {
    fn resolve_metadata_host(&self, host: &str) -> OauthResult<Vec<IpAddr>> {
        assert_eq!(host, "authority.example");
        self.resolved.set(true);
        Ok(vec![PUBLIC])
    }

    fn fetch_metadata_response(
        &self,
        request: &MetadataFetchRequest,
    ) -> OauthResult<MetadataFetchResponse> {
        assert_eq!(request.url(), self.expected_url);
        assert_eq!(request.accept_media_type(), "application/json");
        assert_eq!(request.approved_addresses(), &[PUBLIC]);
        assert!(!request.redirects_allowed());
        Ok(MetadataFetchResponse::new(
            self.status,
            Some(self.media_type.to_owned()),
            Some(u64::try_from(self.body.len()).unwrap()),
            None,
            self.body.to_vec(),
            MetadataConnectionEvidence::new(
                self.peer,
                request.port(),
                request.host().to_owned(),
                request.url().to_owned(),
            ),
        ))
    }
}

#[test]
fn lists_exact_subordinates_with_encoded_repeated_filters_and_protobuf_round_trips() {
    let request = ListFederationSubordinates::default()
        .with_list_endpoint(ENDPOINT)
        .with_entity_types(vec![
            "openid_provider".into(),
            "openid_relying_party".into(),
        ])
        .with_trust_marked(true)
        .with_trust_mark_type("https://marks.example/policy?a=1&b=2")
        .with_intermediate(false);
    let encoded = Zeroizing::new(request.encode_to_vec());
    let decoded = ListFederationSubordinates::decode(&mut encoded.as_slice()).unwrap();
    let transport = Transport::new(
        "https://authority.example:8443/fed/a%2Fb?region=north&entity_type=openid_provider&entity_type=openid_relying_party&trust_marked=true&trust_mark_type=https%3A%2F%2Fmarks.example%2Fpolicy%3Fa%3D1%26b%3D2&intermediate=false",
        br#"["https://one.example/Tenant%2fpath/","https://two.example:443"]"#,
    );
    let result = list_subordinates(&transport, &decoded).unwrap();
    let encoded_result = Zeroizing::new(result.encode_to_vec());
    let decoded_result =
        ListedFederationSubordinates::decode(&mut encoded_result.as_slice()).unwrap();
    assert_eq!(decoded_result, result);
    assert_eq!(
        result
            .entity_ids
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<&str>>(),
        [
            "https://one.example/Tenant%2fpath/",
            "https://two.example:443"
        ]
    );
    assert!(list_subordinates(
        &Transport::new(ENDPOINT, b"[]"),
        &ListFederationSubordinates::default().with_list_endpoint(ENDPOINT),
    )
    .unwrap()
    .entity_ids
    .is_empty());
}

#[test]
fn rejects_malformed_entities_and_unbound_or_wrong_media_responses() {
    let request = ListFederationSubordinates::default().with_list_endpoint(ENDPOINT);
    for body in [
        "null",
        r#"{"entities":[]}"#,
        "[] []",
        r#"[null]"#,
        r#"["https://duplicate.example","https://duplicate.example"]"#,
        r#"["http://insecure.example"]"#,
        r#"["https://auth@example.com"]"#,
        r#"["https://authority.example/example?query"]"#,
        r#"["https://authority.example/different/../entity"]"#,
    ] {
        assert_eq!(
            list_subordinates(&Transport::new(ENDPOINT, body.as_bytes()), &request)
                .unwrap_err()
                .reason(),
            Reason::InvalidMetadata
        );
    }
    for (transport, reason) in [
        (
            Transport {
                peer: LOCAL,
                ..Transport::new(ENDPOINT, b"[]")
            },
            Reason::MetadataConnectionBindingFailed,
        ),
        (
            Transport {
                status: 302,
                ..Transport::new(ENDPOINT, b"[]")
            },
            Reason::MetadataRedirectRejected,
        ),
        (
            Transport {
                status: 400,
                ..Transport::new(ENDPOINT, b"[]")
            },
            Reason::MetadataHttpStatusRejected,
        ),
        (
            Transport {
                media_type: "application/jwt",
                ..Transport::new(ENDPOINT, b"[]")
            },
            Reason::MetadataMediaTypeRejected,
        ),
    ] {
        assert_eq!(
            list_subordinates(&transport, &request)
                .unwrap_err()
                .reason(),
            reason
        );
    }
}

#[test]
fn rejects_conflicting_or_unsafe_requests_before_transport_and_caps_reply_entries() {
    for endpoint in [
        "http://authority.example/list",
        "https://127.0.0.1/list",
        "https://authority.example/list?%65ntity_type=openid_provider",
        "https://authority.example/list#fragment",
        "https://authority.example/different/../list",
    ] {
        let transport = Transport::new(ENDPOINT, b"[]");
        assert_eq!(
            list_subordinates(
                &transport,
                &ListFederationSubordinates::default().with_list_endpoint(endpoint)
            )
            .unwrap_err()
            .reason(),
            Reason::InvalidUrl
        );
        assert!(!transport.resolved.get());
    }
    let transport = Transport::new(ENDPOINT, b"[]");
    let request = ListFederationSubordinates::default()
        .with_list_endpoint(ENDPOINT)
        .with_entity_types(vec!["openid_provider".into(), "openid_provider".into()]);
    assert_eq!(
        list_subordinates(&transport, &request)
            .unwrap_err()
            .reason(),
        Reason::InvalidString
    );
    assert!(!transport.resolved.get());

    let body = serde_json::to_vec(
        &(0..=MAX_LISTED_ENTITIES)
            .map(|index| format!("https://sub.example/{index}"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(
        list_subordinates(
            &Transport::new(ENDPOINT, &body),
            &ListFederationSubordinates::default().with_list_endpoint(ENDPOINT),
        )
        .unwrap_err()
        .reason(),
        Reason::InvalidMetadata
    );
}
