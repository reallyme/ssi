// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! W3C VC Data Model 2.0 credential subject property conformance.

#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_credential::{project_w3c_credential_subjects, W3cCredentialSubjectReason as Reason};
use reallyme_ssi_proto::generated::proto::identity::credential::w3c::v1::{
    ProjectW3cCredentialSubjects, ProjectedW3cCredentialSubjects,
};
use zeroize::Zeroizing;

fn project(json: &str) -> Result<ProjectedW3cCredentialSubjects, Reason> {
    project_w3c_credential_subjects(
        &ProjectW3cCredentialSubjects::default().with_credential_json(json.as_bytes().to_vec()),
    )
    .map_err(|error| error.reason)
}

#[test]
fn uses_credential_subject_and_retains_anonymous_and_identified_objects() {
    let request = ProjectW3cCredentialSubjects::default().with_credential_json(
        r#"{"@context":["https://www.w3.org/ns/credentials/v2"],"sub":"ignored","id":"urn:example:credential","credentialSubject":[{"name":"First","id":"did:example:one"},{"name":"Second"},{"id":"https://EXAMPLE.org/People/P%2f7","name":"Third"}]}"#
            .as_bytes().to_vec(),
    );
    let bytes = Zeroizing::new(request.encode_to_vec());
    let request = ProjectW3cCredentialSubjects::decode(&mut bytes.as_slice()).unwrap();
    let result = project_w3c_credential_subjects(&request).unwrap();
    let bytes = Zeroizing::new(result.encode_to_vec());
    let result_again = ProjectedW3cCredentialSubjects::decode(&mut bytes.as_slice()).unwrap();
    assert_eq!(result_again, result);
    assert_eq!(
        result
            .subjects
            .iter()
            .map(|subject| subject.id.as_ref().map(AsRef::as_ref))
            .collect::<Vec<_>>(),
        [
            Some("did:example:one"),
            None,
            Some("https://EXAMPLE.org/People/P%2f7")
        ]
    );
    let result =
        project(r#"{"credentialSubject":{"id":"urn:example:one","state":"present"}}"#).unwrap();
    assert_eq!(result.subjects.len(), 1);
}

#[test]
fn rejects_missing_and_non_object_credential_subject_values() {
    for (json, reason) in [
        ("{}", Reason::MissingCredentialSubject),
        (
            r#"{"credential_subject":{"name":"wrong property"}}"#,
            Reason::MissingCredentialSubject,
        ),
        (
            r#"{"sub":"did:example:one"}"#,
            Reason::MissingCredentialSubject,
        ),
        (
            r#"{"credentialSubject":[]}"#,
            Reason::InvalidCredentialSubject,
        ),
        (
            r#"{"credentialSubject":null}"#,
            Reason::InvalidCredentialSubject,
        ),
        (
            r#"{"credentialSubject":"not an object"}"#,
            Reason::InvalidCredentialSubject,
        ),
        (
            r#"{"credentialSubject":[{"name":"first"},false]}"#,
            Reason::InvalidCredentialSubject,
        ),
        (r#"{"credentialSubject":{}}"#, Reason::SubjectHasNoClaims),
        (
            r#"{"credentialSubject":{"id":"did:example:one"}}"#,
            Reason::SubjectHasNoClaims,
        ),
        (
            r#"{"credentialSubject":{"@context":{},"id":"did:example:one"}}"#,
            Reason::SubjectHasNoClaims,
        ),
        (
            r#"{"credentialSubject":{"name":"first"},"credentialSubject":{"name":"second"}}"#,
            Reason::InvalidDocument,
        ),
    ] {
        assert_eq!(project(json).unwrap_err(), reason);
    }
}

#[test]
fn rejects_competing_or_invalid_subject_identifier_instances() {
    for (json, reason) in [
        (
            r#"{"credentialSubject":{"name":"one","id":"did:example:one","\u0069d":"did:example:two"}}"#,
            Reason::InvalidDocument,
        ),
        (
            r#"{"credentialSubject":{"name":"one","id":["did:example:one","did:example:two"]}}"#,
            Reason::InvalidSubjectIdentifier,
        ),
        (
            r#"{"credentialSubject":{"name":"one","id":"did:example:one","@id":"did:example:two"}}"#,
            Reason::InvalidSubjectIdentifier,
        ),
        (
            r#"{"credentialSubject":{"name":"one","id":null}}"#,
            Reason::InvalidSubjectIdentifier,
        ),
        (
            r#"{"credentialSubject":{"name":"one","id":"relative/path"}}"#,
            Reason::InvalidSubjectIdentifier,
        ),
        (
            r#"{"credentialSubject":{"name":"one","id":"https://"}} "#,
            Reason::InvalidSubjectIdentifier,
        ),
        (
            r#"{"credentialSubject":{"name":"one","id":" https://example.org"}}"#,
            Reason::InvalidSubjectIdentifier,
        ),
    ] {
        assert_eq!(project(json).unwrap_err(), reason);
    }
    assert!(
        project(r#"{"credentialSubject":{"name":"one","id":"https://example.org/café"}}"#).is_ok()
    );
}

#[test]
fn bounds_subject_collection_and_credential_document() {
    let at_limit =
        serde_json::json!({"credentialSubject": vec![serde_json::json!({"name":"example"}); 256]});
    assert_eq!(project(&at_limit.to_string()).unwrap().subjects.len(), 256);
    let beyond_limit =
        serde_json::json!({"credentialSubject": vec![serde_json::json!({"name":"example"}); 257]});
    assert_eq!(
        project(&beyond_limit.to_string()).unwrap_err(),
        Reason::ResourceLimit
    );
    let oversized = " ".repeat(1_048_577);
    assert_eq!(project(&oversized).unwrap_err(), Reason::ResourceLimit);
}
