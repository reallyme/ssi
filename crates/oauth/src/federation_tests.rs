// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr};

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    FetchFederationSubordinateStatement, ReceivedFederationSubordinateStatement,
};
use zeroize::Zeroizing;

use super::{
    configuration_endpoint, fetch_entity_configuration, fetch_subordinate_statement,
    EntityConfigurationHeader, EntityConfigurationIdentifiers, FetchFederationEntityConfiguration,
    ReceivedFederationEntityConfiguration, ENTITY_STATEMENT_TYPE,
};
use crate::jwt::{sign_compact_jwt, JwtSigner};
use crate::{
    MetadataConnectionEvidence, MetadataFetchRequest, MetadataFetchResponse, MetadataFetcher,
    OauthResult, Reason,
};

const ENTITY: &str = "https://federation.example:8443/tenant/example%2Fapp/";
const CONFIGURATION_URL: &str =
    "https://federation.example:8443/tenant/example%2Fapp/.well-known/openid-federation";
const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14));
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct FixtureSigner;

impl JwtSigner for FixtureSigner {
    fn algorithm(&self) -> &str {
        "ES256"
    }

    fn sign(&self, _: &[u8]) -> OauthResult<Vec<u8>> {
        // These tests cover retrieval and format admission. Signature and
        // federation trust validation belong to their own operations.
        Ok(vec![8; 64])
    }
}

fn compact(issuer: &str, subject: &str, typ: &str) -> Vec<u8> {
    let header = EntityConfigurationHeader::default()
        .with_typ(typ.to_owned())
        .with_alg("ES256".to_owned())
        .with_kid("signing-key".to_owned());
    let payload = EntityConfigurationIdentifiers::default()
        .with_iss(issuer.to_owned())
        .with_sub(subject.to_owned());
    sign_compact_jwt(&header, &payload, &FixtureSigner)
        .unwrap()
        .as_str()
        .as_bytes()
        .to_vec()
}

struct Transport {
    expected_url: &'static str,
    addresses: Vec<IpAddr>,
    peer: IpAddr,
    media_type: &'static str,
    status: u16,
    body: Vec<u8>,
}

impl Transport {
    fn new(body: Vec<u8>) -> Self {
        Self {
            expected_url: CONFIGURATION_URL,
            addresses: vec![PUBLIC],
            peer: PUBLIC,
            media_type: "application/entity-statement+jwt",
            status: 200,
            body,
        }
    }
}

impl MetadataFetcher for Transport {
    fn resolve_metadata_host(&self, host: &str) -> OauthResult<Vec<IpAddr>> {
        assert_eq!(host, "federation.example");
        Ok(self.addresses.clone())
    }

    fn fetch_metadata_response(
        &self,
        request: &MetadataFetchRequest,
    ) -> OauthResult<MetadataFetchResponse> {
        assert_eq!(request.url(), self.expected_url);
        assert_eq!(request.port().get(), 8443);
        assert_eq!(
            request.accept_media_type(),
            "application/entity-statement+jwt"
        );
        assert_eq!(request.approved_addresses(), &[PUBLIC]);
        assert!(!request.redirects_allowed());
        Ok(MetadataFetchResponse::new(
            self.status,
            Some(self.media_type.to_owned()),
            Some(u64::try_from(self.body.len()).unwrap()),
            None,
            self.body.clone(),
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
fn fetch_round_trips_the_exact_entity_configuration_and_identifier() {
    let request = FetchFederationEntityConfiguration::default().with_entity_id(ENTITY.to_owned());
    let encoded = Zeroizing::new(request.encode_to_vec());
    let decoded = FetchFederationEntityConfiguration::decode(&mut encoded.as_slice()).unwrap();
    let transport = Transport::new(compact(ENTITY, ENTITY, ENTITY_STATEMENT_TYPE));
    let result = fetch_entity_configuration(&transport, &decoded).unwrap();
    let encoded_result = Zeroizing::new(result.encode_to_vec());
    let decoded_result =
        ReceivedFederationEntityConfiguration::decode(&mut encoded_result.as_slice()).unwrap();

    assert_eq!(decoded_result.entity_id.as_ref(), ENTITY);
    assert_eq!(decoded_result.configuration_jwt.as_slice(), transport.body);
    assert_eq!(
        configuration_endpoint("https://federation.example")
            .unwrap()
            .as_str(),
        "https://federation.example/.well-known/openid-federation",
    );
}

#[test]
fn rejects_unbound_transport_and_misidentified_or_malformed_configurations() {
    let request = FetchFederationEntityConfiguration::default().with_entity_id(ENTITY.to_owned());
    let matching = compact(ENTITY, ENTITY, ENTITY_STATEMENT_TYPE);
    for (transport, reason) in [
        (
            Transport {
                addresses: vec![PUBLIC, LOOPBACK],
                ..Transport::new(matching.clone())
            },
            Reason::InvalidUrl,
        ),
        (
            Transport {
                peer: LOOPBACK,
                ..Transport::new(matching.clone())
            },
            Reason::MetadataConnectionBindingFailed,
        ),
        (
            Transport {
                status: 302,
                ..Transport::new(matching.clone())
            },
            Reason::MetadataRedirectRejected,
        ),
        (
            Transport {
                media_type: "application/json",
                ..Transport::new(matching)
            },
            Reason::MetadataMediaTypeRejected,
        ),
        (
            Transport::new(compact(
                "https://different.example",
                ENTITY,
                ENTITY_STATEMENT_TYPE,
            )),
            Reason::InvalidMetadata,
        ),
        (
            Transport::new(compact(
                ENTITY,
                ENTITY.trim_end_matches('/'),
                ENTITY_STATEMENT_TYPE,
            )),
            Reason::InvalidMetadata,
        ),
        (
            Transport::new(compact(ENTITY, ENTITY, "JWT")),
            Reason::InvalidMetadata,
        ),
    ] {
        assert_eq!(
            fetch_entity_configuration(&transport, &request)
                .unwrap_err()
                .reason(),
            reason
        );
    }
    const MAX_FIXTURE_BYTES: usize = crate::validation::MAX_JSON_BYTES.checked_add(1).unwrap();
    assert_eq!(
        fetch_entity_configuration(&Transport::new(vec![0; MAX_FIXTURE_BYTES]), &request)
            .unwrap_err()
            .reason(),
        Reason::MetadataResponseTooLarge,
    );
    assert!(
        fetch_entity_configuration(&Transport::new(b"not-a-compact-jws".to_vec()), &request)
            .is_err()
    );
    for invalid in [
        "http://federation.example",
        "https:///federation.example",
        "https://operator@federation.example",
        "https://federation.example:/issuer",
        "https://federation.example/issuer?",
        "https://federation.example/issuer#",
        "https://federation.example/first/../issuer",
        "https://127.0.0.1/",
    ] {
        assert_eq!(
            configuration_endpoint(invalid).unwrap_err().reason(),
            Reason::InvalidUrl
        );
    }
}

const FETCH_ENDPOINT: &str = "https://federation.example:8443/statement?tenant=one";
const SUBORDINATE: &str = "https://subject.example/path/a%2Fb";
const FETCH_URL: &str =
    "https://federation.example:8443/statement?tenant=one&sub=https%3A%2F%2Fsubject.example%2Fpath%2Fa%252Fb";

fn subordinate_request() -> FetchFederationSubordinateStatement {
    FetchFederationSubordinateStatement::default()
        .with_issuer_entity_id(ENTITY)
        .with_subordinate_entity_id(SUBORDINATE)
        .with_fetch_endpoint(FETCH_ENDPOINT)
}

#[test]
fn fetches_the_exact_subordinate_statement_over_a_bound_query() {
    let request = subordinate_request();
    let encoded = Zeroizing::new(request.encode_to_vec());
    let request = FetchFederationSubordinateStatement::decode(&mut encoded.as_slice()).unwrap();
    let transport = Transport {
        expected_url: FETCH_URL,
        ..Transport::new(compact(ENTITY, SUBORDINATE, ENTITY_STATEMENT_TYPE))
    };
    let result = fetch_subordinate_statement(&transport, &request).unwrap();
    let encoded = Zeroizing::new(result.encode_to_vec());
    let decoded = ReceivedFederationSubordinateStatement::decode(&mut encoded.as_slice()).unwrap();
    assert_eq!(decoded, result);
    assert_eq!(result.issuer_entity_id.as_ref(), ENTITY);
    assert_eq!(result.subordinate_entity_id.as_ref(), SUBORDINATE);
    assert_eq!(result.subordinate_statement_jwt.as_slice(), transport.body);
}

#[test]
fn subordinate_fetch_rejects_conflicting_queries_and_identifiers() {
    let transport = Transport::new(Vec::new());
    for endpoint in [
        "https://federation.example:8443/statement?s%75b=other",
        "https://federation.example:8443/mismatch/../statement",
        "https://federation.example:8443/statement#selection",
    ] {
        let request = subordinate_request().with_fetch_endpoint(endpoint);
        assert_eq!(
            fetch_subordinate_statement(&transport, &request)
                .unwrap_err()
                .reason(),
            Reason::InvalidUrl
        );
    }
    let request = subordinate_request().with_subordinate_entity_id(ENTITY);
    assert_eq!(
        fetch_subordinate_statement(&transport, &request)
            .unwrap_err()
            .reason(),
        Reason::InvalidMetadata
    );
    let request = subordinate_request();
    for (issuer, subject) in [
        (SUBORDINATE, ENTITY),
        (ENTITY, "https://subject.example/path/a%2fb"),
        ("https://different.example", SUBORDINATE),
        (ENTITY, ENTITY),
    ] {
        let transport = Transport {
            expected_url: FETCH_URL,
            ..Transport::new(compact(issuer, subject, ENTITY_STATEMENT_TYPE))
        };
        assert_eq!(
            fetch_subordinate_statement(&transport, &request)
                .unwrap_err()
                .reason(),
            Reason::InvalidMetadata
        );
    }
}
