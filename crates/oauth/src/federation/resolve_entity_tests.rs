// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    ResolveFederationEntity, ResolvedFederationEntity,
};
use reallyme_ssi_proto::GuardedBytes;
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    MetadataConnectionEvidence, MetadataFetchRequest, MetadataFetchResponse, MetadataFetcher,
    OauthError, OauthResult, Reason,
};

use super::super::validate_trust_chain::tests::{statement, TestKey};
use super::resolve_entity;

const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14));
const SUBJECT: &str = "https://member.example";
const ANCHOR: &str = "https://anchor.example";
const INTERMEDIATE: &str = "https://authority.example";
const BAD_BRANCH: &str = "https://unavailable.example";
const LEAF_CONFIGURATION: &str = "https://member.example/.well-known/openid-federation";
const INTERMEDIATE_CONFIGURATION: &str = "https://authority.example/.well-known/openid-federation";
const ANCHOR_CONFIGURATION: &str = "https://anchor.example/.well-known/openid-federation";
const BAD_BRANCH_CONFIGURATION: &str = "https://unavailable.example/.well-known/openid-federation";
const LEAF_STATEMENT: &str = "https://authority.example/fetch?sub=https%3A%2F%2Fmember.example";
const INTERMEDIATE_STATEMENT: &str =
    "https://anchor.example/fetch?sub=https%3A%2F%2Fauthority.example";

struct Transport {
    documents: BTreeMap<&'static str, GuardedBytes>,
    calls: RefCell<Vec<String>>,
}

impl MetadataFetcher for Transport {
    fn resolve_metadata_host(&self, _: &str) -> OauthResult<Vec<IpAddr>> {
        Ok(vec![PUBLIC])
    }

    fn fetch_metadata_response(
        &self,
        request: &MetadataFetchRequest,
    ) -> OauthResult<MetadataFetchResponse> {
        assert_eq!(
            request.accept_media_type(),
            "application/entity-statement+jwt"
        );
        assert_eq!(request.approved_addresses(), &[PUBLIC]);
        assert!(!request.redirects_allowed());
        self.calls.borrow_mut().push(request.url().to_owned());
        let body = self
            .documents
            .get(request.url())
            .ok_or_else(|| OauthError::new(Reason::MetadataHttpStatusRejected))?;
        Ok(MetadataFetchResponse::new(
            200,
            Some("application/entity-statement+jwt".to_owned()),
            Some(u64::try_from(body.len()).unwrap()),
            None,
            body.as_slice().to_vec(),
            MetadataConnectionEvidence::new(
                PUBLIC,
                request.port(),
                request.host().to_owned(),
                request.url().to_owned(),
            ),
        ))
    }
}

fn federation() -> (Transport, ResolveFederationEntity) {
    let leaf = TestKey::new("leaf", 10);
    let anchor = TestKey::new("anchor", 11);
    let intermediate = TestKey::new("intermediate", 12);
    let leaf_configuration = statement(
        &leaf,
        json!({
            "iss": SUBJECT, "sub": SUBJECT, "jwks": leaf.jwks(),
            "authority_hints": [BAD_BRANCH, INTERMEDIATE],
            "metadata": { "openid_relying_party": { "client_name": "Original" } }
        }),
    );
    let intermediate_configuration = statement(
        &intermediate,
        json!({
            "iss": INTERMEDIATE, "sub": INTERMEDIATE, "jwks": intermediate.jwks(),
            "authority_hints": [ANCHOR],
            "metadata": { "federation_entity": {
                "federation_fetch_endpoint": "https://authority.example/fetch"
            }}
        }),
    );
    let anchor_configuration = statement(
        &anchor,
        json!({
            "iss": ANCHOR, "sub": ANCHOR, "jwks": anchor.jwks(),
            "metadata": { "federation_entity": {
                "federation_fetch_endpoint": "https://anchor.example/fetch"
            }}
        }),
    );
    let leaf_statement = statement(
        &intermediate,
        json!({
            "iss": INTERMEDIATE, "sub": SUBJECT, "jwks": leaf.jwks(),
            "metadata": { "openid_relying_party": { "client_name": "Approved" } }
        }),
    );
    let intermediate_statement = statement(
        &anchor,
        json!({
            "iss": ANCHOR, "sub": INTERMEDIATE, "jwks": intermediate.jwks(),
        }),
    );
    let transport = Transport {
        documents: BTreeMap::from([
            (LEAF_CONFIGURATION, leaf_configuration),
            (INTERMEDIATE_CONFIGURATION, intermediate_configuration),
            (ANCHOR_CONFIGURATION, anchor_configuration),
            (LEAF_STATEMENT, leaf_statement),
            (INTERMEDIATE_STATEMENT, intermediate_statement),
        ]),
        calls: RefCell::default(),
    };
    let request = ResolveFederationEntity::default()
        .with_entity_id(SUBJECT)
        .with_trust_anchor_entity_id(ANCHOR)
        .with_trust_anchor_jwks_json(serde_json::to_vec(&anchor.jwks()).unwrap())
        .with_evaluated_at(1_800_000_100.0);
    (transport, request)
}

#[test]
fn resolves_an_authenticated_chain_after_an_unavailable_authority_hint() {
    let (transport, request) = federation();
    let result = resolve_entity(&transport, &request).unwrap();
    let chain = result.chain.as_option().unwrap();
    assert_eq!(chain.subject_entity_id.as_ref(), SUBJECT);
    assert_eq!(
        chain.resolved_metadata_json.as_slice(),
        br#"{"openid_relying_party":{"client_name":"Approved"}}"#
    );
    let returned = &result.accepted_statements.as_option().unwrap().statements;
    let expected = [
        LEAF_CONFIGURATION,
        LEAF_STATEMENT,
        INTERMEDIATE_STATEMENT,
        ANCHOR_CONFIGURATION,
    ]
    .map(|url| transport.documents.get(url).unwrap().clone());
    assert!(returned.iter().eq(expected.iter()));
    assert!(transport
        .calls
        .borrow()
        .iter()
        .any(|url| url == BAD_BRANCH_CONFIGURATION));
}

#[test]
fn rejects_wrong_anchor_keys_before_using_its_advertised_fetch_endpoint() {
    let (transport, mut request) = federation();
    let unrelated = TestKey::new("anchor", 13);
    request.trust_anchor_jwks_json = serde_json::to_vec(&unrelated.jwks()).unwrap().into();
    assert_eq!(
        resolve_entity(&transport, &request).unwrap_err().reason(),
        Reason::VerificationFailed
    );
    assert!(transport
        .calls
        .borrow()
        .iter()
        .any(|url| url == ANCHOR_CONFIGURATION));
    assert!(!transport
        .calls
        .borrow()
        .iter()
        .any(|url| url == INTERMEDIATE_STATEMENT));
}

#[test]
fn resolves_after_generated_request_and_response_round_trip() {
    let (transport, request) = federation();
    let encoded = Zeroizing::new(request.encode_to_vec());
    let request = ResolveFederationEntity::decode(&mut encoded.as_slice()).unwrap();
    let response = resolve_entity(&transport, &request).unwrap();
    let encoded = Zeroizing::new(response.encode_to_vec());
    assert_eq!(
        ResolvedFederationEntity::decode(&mut encoded.as_slice()).unwrap(),
        response
    );
}
