// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Issuer identifier projection for compact W3C VC Data Model 2.0 credentials.

#![allow(clippy::expect_used)]

use buffa::Message;
use reallyme_credential::{project_w3c_credential_issuer, W3cCredentialIssuerReason as Reason};
use reallyme_ssi_proto::generated::proto::identity::credential::w3c::v1::{
    ProjectW3cCredentialIssuer, ProjectedW3cCredentialIssuer,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use zeroize::Zeroizing;

fn project(json: &str) -> Result<ProjectedW3cCredentialIssuer, Reason> {
    let request =
        ProjectW3cCredentialIssuer::default().with_credential_json(json.as_bytes().to_vec());
    let encoded = Zeroizing::new(request.encode_to_vec());
    let request = ProjectW3cCredentialIssuer::decode(&mut encoded.as_slice())
        .expect("generated issuer request");
    let projected = project_w3c_credential_issuer(&request).map_err(|error| error.reason)?;
    let encoded = Zeroizing::new(projected.encode_to_vec());
    let decoded = ProjectedW3cCredentialIssuer::decode(&mut encoded.as_slice())
        .expect("generated issuer projection");
    assert_eq!(decoded, projected);
    Ok(decoded)
}

#[test]
fn issuer_projection_distinguishes_missing_and_invalid_issuer_on_the_wire() {
    for (json, reason) in [
        (
            "{}",
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_ISSUER,
        ),
        (
            r#"{"issuer":"relative/path"}"#,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ISSUER_ID,
        ),
    ] {
        let request =
            ProjectW3cCredentialIssuer::default().with_credential_json(json.as_bytes().to_vec());
        assert_eq!(
            project_w3c_credential_issuer(&request)
                .err()
                .map(IdentityCoreErrorReason::from),
            Some(reason),
        );
    }
}

#[test]
fn preserves_the_exact_credential_issuer_independently_of_protocol_metadata_and_keys() {
    for (document, identifier) in [
        (
            r#"{"issuer":"did:example:credential-signer","credential_issuer":"https://issuer.example/offer","credentialSubject":{"id":"did:example:subject","name":"Example"},"proof":{"verificationMethod":"did:example:credential-signer#key-2"}}"#,
            "did:example:credential-signer",
        ),
        (
            r#"{"issuer":{"id":"https://EXAMPLE.org/Issuers/%2f0","name":"Example"},"credential_issuer":"https://issuer.example/offer","proof":{"verificationMethod":"did:example:proof-key#current"}}"#,
            "https://EXAMPLE.org/Issuers/%2f0",
        ),
    ] {
        let issuer = project(document).expect("issuer form allowed by VC Data Model 2.0");
        assert_eq!(issuer.issuer_id.as_ref(), identifier);
    }
}

#[test]
fn rejects_absent_ambiguous_or_malformed_credential_issuer_identifiers() {
    for (document, reason) in [
        (
            r#"{"credential_issuer":"https://issuer.example","iss":"did:example:issuer","proof":{"verificationMethod":"did:example:key"}}"#,
            Reason::MissingIssuer,
        ),
        (
            r#"{"issuer":"relative/path"}"#,
            Reason::InvalidIssuerIdentifier,
        ),
        (r#"{"issuer":"https://"}"#, Reason::InvalidIssuerIdentifier),
        (r#"{"issuer":null}"#, Reason::InvalidIssuerIdentifier),
        (
            r#"{"issuer":{"issuer":"did:example:issuer"}}"#,
            Reason::InvalidIssuerIdentifier,
        ),
        (
            r#"{"issuer":{"id":"did:example:issuer","@id":"did:example:other"}}"#,
            Reason::InvalidIssuerIdentifier,
        ),
        (
            r#"{"issuer":{"id":"did:example:one","\u0069d":"did:example:two"}}"#,
            Reason::InvalidDocument,
        ),
        (
            r#"{"issuer":"did:example:one","issuer":"did:example:two"}"#,
            Reason::InvalidDocument,
        ),
        (
            r#"{"issuer":["did:example:issuer"]}"#,
            Reason::InvalidIssuerIdentifier,
        ),
    ] {
        assert_eq!(
            project(document).expect_err("issuer projection must fail"),
            reason
        );
    }
}
