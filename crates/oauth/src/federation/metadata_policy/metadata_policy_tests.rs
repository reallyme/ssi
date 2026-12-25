// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    AppliedFederationMetadataPolicy, ApplyFederationMetadataPolicy,
    FederationMetadataPolicyCritical,
};
use reallyme_ssi_proto::GuardedBytes;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{apply_metadata_policy, FederationPolicyReason as Reason, MAX_POLICY_DOCUMENTS};
use crate::validation::MAX_JSON_BYTES;

fn request(metadata: &str, policies: &[&str]) -> ApplyFederationMetadataPolicy {
    ApplyFederationMetadataPolicy::default()
        .with_entity_metadata_json(metadata.as_bytes().to_vec())
        .with_superior_metadata_policy_json(
            policies
                .iter()
                .map(|policy| GuardedBytes::from(policy.as_bytes().to_vec()))
                .collect::<Vec<_>>(),
        )
}

fn resolve(request: &ApplyFederationMetadataPolicy) -> Value {
    let result = apply_metadata_policy(request).unwrap();
    serde_json::from_slice(result.metadata_json.as_slice()).unwrap()
}

#[test]
fn resolves_anchor_and_intermediate_operators_after_the_direct_superior_overrides() {
    let input = request(
        r#"{"openid_relying_party":{"grant_types":["refresh_token","implicit"],"contacts":["rp@example.com","anchor@example.com"],"token_endpoint_auth_method":"unsupported","obsolete":true,"scope":"openid profile offline_access","security":{}},"unknown_role":{"untouched":true}}"#,
        &[
            r#"{"openid_relying_party":{"grant_types":{"default":["authorization_code"],"subset_of":["authorization_code","refresh_token"],"superset_of":["authorization_code"]},"contacts":{"add":["anchor@example.com"]},"token_endpoint_auth_method":{"one_of":["private_key_jwt","self_signed_tls_client_auth"],"essential":true},"subject_type":{"value":"pairwise"},"timeout":{"default":9007199254740993},"obsolete":{"value":null},"scope":{"subset_of":["openid","email"],"add":["email"]},"security":{"essential":true}}}"#,
            r#"{"openid_relying_party":{"grant_types":{"subset_of":["authorization_code"]},"contacts":{"add":["intermediate@example.com"]},"token_endpoint_auth_method":{"one_of":["self_signed_tls_client_auth"],"essential":false},"subject_type":{"value":"pairwise"},"security":{"optional_extension":"ignored"}}}"#,
        ],
    )
    .with_immediate_superior_metadata_json(
        br#"{"openid_relying_party":{"grant_types":["authorization_code","refresh_token"],"token_endpoint_auth_method":"self_signed_tls_client_auth"},"unadvertised":{"added":true}}"#.to_vec(),
    );

    let encoded_request = Zeroizing::new(input.encode_to_vec());
    let decoded = ApplyFederationMetadataPolicy::decode(&mut encoded_request.as_slice()).unwrap();
    let result = apply_metadata_policy(&decoded).unwrap();
    let encoded_result = Zeroizing::new(result.encode_to_vec());
    let decoded_result =
        AppliedFederationMetadataPolicy::decode(&mut encoded_result.as_slice()).unwrap();
    assert_eq!(result, decoded_result);
    assert_eq!(
        serde_json::from_slice::<Value>(decoded_result.metadata_json.as_slice()).unwrap(),
        json!({
            "openid_relying_party": {
                "grant_types": ["authorization_code"],
                "contacts": ["rp@example.com", "anchor@example.com", "intermediate@example.com"],
                "token_endpoint_auth_method": "self_signed_tls_client_auth",
                "subject_type": "pairwise",
                "timeout": 9007199254740993_u64,
                "scope": "openid email",
                "security": {}
            },
            "unknown_role": { "untouched": true }
        })
    );
}

#[test]
fn uses_application_order_and_distinguishes_absence_from_an_empty_array() {
    let input = request(
        r#"{"oauth_client":{"grant_types":["unsupported"],"scope":"profile","enabled":false,"send_empty":true}}"#,
        &[
            r#"{"oauth_client":{"grant_types":{"subset_of":["authorization_code"],"essential":true},"scope":{"subset_of":["openid"]},"additional":{"add":["a","a"],"default":["b"]},"voluntary":{"superset_of":["a"]},"enabled":{"default":true},"send_empty":{"value":[],"essential":true}}}"#,
        ],
    );
    assert_eq!(
        resolve(&input),
        json!({"oauth_client":{
            "grant_types": [], "scope":"", "additional":["a"], "enabled":false, "send_empty":[]
        }})
    );
    assert_eq!(
        resolve(&request(
            "{}",
            &[r#"{"oauth_client":{"grant_types":{"essential":true}}}"#]
        )),
        json!({})
    );

    let input = request(
        r#"{"oauth_client":{}}"#,
        &[
            r#"{"oauth_client":{"items":{"value":["b","a"],"add":["a"],"subset_of":["a","b","c"],"superset_of":["a"]}}}"#,
            r#"{"oauth_client":{"items":{"add":["b"],"superset_of":["b"],"subset_of":["b","a"]}}}"#,
        ],
    );
    assert_eq!(resolve(&input), json!({"oauth_client":{"items":["b","a"]}}));
}

#[test]
fn rejects_conflicting_policies_before_using_any_entity_metadata() {
    for incompatible in [
        r#"{"r":{"p":{"value":null,"essential":true}}}"#,
        r#"{"r":{"p":{"value":null,"default":true}}}"#,
        r#"{"r":{"p":{"one_of":["a"],"add":["a"]}}}"#,
        r#"{"r":{"p":{"one_of":["a"],"value":"b"}}}"#,
        r#"{"r":{"p":{"add":["b"],"subset_of":["a"]}}}"#,
        r#"{"r":{"p":{"subset_of":["a"],"superset_of":["b"]}}}"#,
        r#"{"r":{"p":{"value":["a"],"superset_of":["b"]}}}"#,
        r#"{"r":{"p":{"value":["a"],"subset_of":["b"]}}}"#,
        r#"{"r":{"p":{"value":["a"],"add":["b"]}}}"#,
    ] {
        assert_eq!(
            apply_metadata_policy(&request("{}", &[incompatible]))
                .unwrap_err()
                .reason,
            Reason::ConflictingPolicy
        );
    }
    for (first, second) in [
        (r#"{"r":{"p":{"value":1}}}"#, r#"{"r":{"p":{"value":2}}}"#),
        (
            r#"{"r":{"p":{"default":"a"}}}"#,
            r#"{"r":{"p":{"default":"b"}}}"#,
        ),
        (
            r#"{"r":{"p":{"one_of":["a"]}}}"#,
            r#"{"r":{"p":{"one_of":["b"]}}}"#,
        ),
        (
            r#"{"r":{"p":{"subset_of":["a"]}}}"#,
            r#"{"r":{"p":{"superset_of":["b"]}}}"#,
        ),
    ] {
        assert_eq!(
            apply_metadata_policy(&request("{}", &[first, second]))
                .unwrap_err()
                .reason,
            Reason::ConflictingPolicy
        );
    }
}

#[test]
fn rejects_malformed_inputs_unsatisfied_requirements_and_critical_extensions() {
    for (metadata, policy, reason) in [
        (
            "{}",
            r#"{"r":{"p":{"value":true,"value":false}}}"#,
            Reason::InvalidDocument,
        ),
        ("{}", r#"{"r":{"p":{}}}"#, Reason::InvalidDocument),
        (
            "{}",
            r#"{"r":{"p":{"default":null}}}"#,
            Reason::InvalidOperatorValue,
        ),
        (
            "{}",
            r#"{"r":{"p":{"add":"string"}}}"#,
            Reason::InvalidOperatorValue,
        ),
        (
            "{}",
            r#"{"r":{"p":{"essential":0}}}"#,
            Reason::InvalidOperatorValue,
        ),
        (
            r#"{"r":{"p":null}}"#,
            r#"{"r":{"p":{"value":true}}}"#,
            Reason::InvalidDocument,
        ),
        (
            r#"{"r":[]}"#,
            r#"{"r":{"p":{"value":true}}}"#,
            Reason::InvalidDocument,
        ),
        (
            r#"{"r":{}}"#,
            r#"{"r":{"p":{"essential":true}}}"#,
            Reason::PolicyNotSatisfied,
        ),
        (
            r#"{"r":{"p":"b"}}"#,
            r#"{"r":{"p":{"one_of":["a"]}}}"#,
            Reason::PolicyNotSatisfied,
        ),
        (
            r#"{"r":{"p":["b"]}}"#,
            r#"{"r":{"p":{"superset_of":["a"]}}}"#,
            Reason::PolicyNotSatisfied,
        ),
        (
            r#"{"r":{"p":[42]}}"#,
            r#"{"r":{"p":{"subset_of":["a"]}}}"#,
            Reason::PolicyNotSatisfied,
        ),
        (
            r#"{"r":{"p":{}}}"#,
            r#"{"r":{"p":{"default":true}}}"#,
            Reason::PolicyNotSatisfied,
        ),
        (
            r#"{"oauth_client":{"scope":"openid  profile"}}"#,
            r#"{"oauth_client":{"scope":{"add":["email"]}}}"#,
            Reason::PolicyNotSatisfied,
        ),
        (
            r#"{"oauth_client":{"scope":"openid"}}"#,
            r#"{"oauth_client":{"scope":{"add":["embedded space"]}}}"#,
            Reason::InvalidOperatorValue,
        ),
    ] {
        assert_eq!(
            apply_metadata_policy(&request(metadata, &[policy]))
                .unwrap_err()
                .reason,
            reason
        );
    }

    for (names, reason) in [
        (vec![], Reason::InvalidDocument),
        (vec!["value".into()], Reason::InvalidDocument),
        (
            vec!["unsupported_extension".into()],
            Reason::UnsupportedCriticalOperator,
        ),
    ] {
        let input = request("{}", &[]).with_critical_operator_claims(vec![
            FederationMetadataPolicyCritical::default().with_operator_names(names),
        ]);
        assert_eq!(apply_metadata_policy(&input).unwrap_err().reason, reason);
    }
}

#[test]
fn refuses_over_budget_inputs_and_results() {
    let documents = vec![r#"{"r":{"p":{"essential":true}}}"#; MAX_FIXTURE_POLICY_DOCUMENTS];
    assert_eq!(
        apply_metadata_policy(&request("{}", &documents))
            .unwrap_err()
            .reason,
        Reason::ResourceLimit
    );
    let padded = "x".repeat(MAX_JSON_BYTES / 2);
    let metadata = json!({"r":{"p":padded}}).to_string();
    let policy = json!({"r":{"q":{"default":padded}}}).to_string();
    assert_eq!(
        apply_metadata_policy(&request(&metadata, &[&policy]))
            .unwrap_err()
            .reason,
        Reason::ResourceLimit
    );
}

const MAX_FIXTURE_POLICY_DOCUMENTS: usize = MAX_POLICY_DOCUMENTS.checked_add(1).unwrap();
