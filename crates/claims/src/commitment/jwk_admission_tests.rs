// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_public_key_representation, CredentialAlgorithm, PublicKeyRepresentation};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use crate::{ClaimsError, ClaimsInvalidReason};

const PREFIX: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo""#;

fn validate(suffix: &str) -> Result<(), ClaimsError> {
    let json = format!("{PREFIX}{suffix}");
    validate_public_key_representation(
        CredentialAlgorithm::Ed25519,
        &PublicKeyRepresentation::JwkJson(json.into_bytes()),
    )
}

#[test]
fn generated_admission_preserves_legacy_optional_and_irrelevant_values() {
    for suffix in [
        "}",
        r#", "alg":null,"use":null,"kid":null}"#,
        r#", "y":{"ignored":[null,true,123]},"pub":[1,2,3]}"#,
        r#", "key_ops":["verify"],"kid":"escaped\u002did"}"#,
    ] {
        assert!(validate(suffix).is_ok(), "{suffix}");
    }
}

#[test]
fn generated_admission_rejects_null_operations_aliases_duplicates_and_private_members() {
    for suffix in [
        r#", "key_ops":null}"#,
        r#", "key_ops":[]}"#,
        r#", "key_ops":[null]}"#,
        r#", "key_ops":["verify","verify"]}"#,
        r#", "key_ops":["verify"],"key_ops":["verify"]}"#,
        r#", "key_ops":["verify"],"keyOps":["verify"]}"#,
        r#", "alg":null,"alg":"EdDSA"}"#,
        r#", "kid":false}"#,
        r#", "use":[]} "#,
        r#", "d":"private"}"#,
        r#", "unknown":{"nested":"value"}}"#,
    ] {
        assert!(((validate(suffix)).err().map(IdentityReason::from) == Some(IdentityReason::from(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial
        )))), "{suffix}");
    }
    for json in [b"[]".as_slice(), b"null", b"{}", br#"{"kty":null}"#] {
        assert!(validate_public_key_representation(
            CredentialAlgorithm::Ed25519,
            &PublicKeyRepresentation::JwkJson(json.to_vec()),
        ).is_err());
    }
}
