// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A generated header must retain the suite's original object-only policy.

#![allow(clippy::unwrap_used)]

use reallyme_codec::base64url::{base64url_bytes_to_bytes, bytes_to_base64url};
use reallyme_crypto::{core::Algorithm, dispatch::generate_multikey_keypair};
use reallyme_data_integrity::suites::es256_jws_cid_2025::{
    sign_es256_jws_cid_2025, verify_es256_jws_cid_2025, Es256JwsCid2025Error,
};
use reallyme_did_types::{DIDDocument, VerificationMethod};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn generated_payload_preserves_escaping_and_headers_keep_strict_admission() {
    let keypair = generate_multikey_keypair(Algorithm::P256).unwrap();
    let current_core = "cid:\"\\\n\u{0000}é";
    let created = "2026-01-01T00:00:00Z\t\u{0008}\u{000c}";
    let proof = sign_es256_jws_cid_2025(
        current_core,
        keypair.secret_key.as_ref(),
        "did:me:issuer#key",
        created,
    )
    .unwrap();
    let original = proof.jws.as_ref().unwrap();
    let mut segments = original.split('.');
    let header = segments.next().unwrap();
    let payload = segments.next().unwrap().to_owned();
    let signature = segments.next().unwrap().to_owned();
    assert!(segments.next().is_none());
    assert_eq!(header, "eyJhbGciOiJFUzI1NiJ9");
    assert_eq!(
        base64url_bytes_to_bytes(payload.as_bytes()).unwrap(),
        serde_json::to_vec(&(current_core, created)).unwrap()
    );

    let mut document = DIDDocument::default();
    document.current_core = current_core.to_owned();
    document.verification_method = vec![VerificationMethod {
        id: "did:me:issuer#key".to_owned(),
        vm_type: "Multikey".to_owned(),
        controller: "did:me:issuer".to_owned(),
        public_key_multibase: keypair.public_key_multikey.clone(),
        algorithm: Some("P-256".to_owned()),
    }];
    document.assertion_method = vec!["did:me:issuer#key".to_owned()];
    document.data_integrity_proof = Some(proof);
    assert_eq!(verify_es256_jws_cid_2025(&document), Ok(()));

    for invalid in [
        r#"["ES256"]"#,
        r#"null"#,
        r#"{}"#,
        r#"{"alg":null}"#,
        r#"{"alg":256}"#,
        r#"{"alg":"ES384"}"#,
        r#"{"alg":"ES256","kid":"unapproved"}"#,
        r#"{"alg":"ES256","alg":"ES256"}"#,
        r#"{"alg":"ES256","future":}"#,
    ] {
        document.data_integrity_proof.as_mut().unwrap().jws = Some(format!(
            "{}.{payload}.{signature}",
            bytes_to_base64url(invalid.as_bytes())
        ));
        assert_eq!(
            (verify_es256_jws_cid_2025(&document))
                .err()
                .map(IdentityReason::from),
            Some(IdentityReason::from(Es256JwsCid2025Error::BadJwsHeader))
        );
    }
}
