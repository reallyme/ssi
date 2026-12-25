// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{jwk_thumbprint, MAX_JWK_MEMBER_BYTES};
use crate::SiopVerifierError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn okp_thumbprint_matches_rfc8037_vector() {
    // RFC 8037 Appendix A.3.
    let thumbprint = jwk_thumbprint(
        "OKP",
        "Ed25519",
        "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        None,
    )
    .unwrap();
    assert_eq!(thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
}

#[test]
fn thumbprint_rejects_inconsistent_key_shapes() {
    for result in [
        jwk_thumbprint("EC", "P-256", "x", None),
        jwk_thumbprint("OKP", "Ed25519", "x", Some("y")),
        jwk_thumbprint("OKP", "", "x", None),
        jwk_thumbprint("RSA", "Ed25519", "x", None),
    ] {
        assert!(matches!(result, Err(SiopVerifierError::SubjectMismatch)));
    }
}

#[test]
fn thumbprint_keeps_the_siop_member_byte_limit() {
    // The shared primitive admits larger members for other protocols. SIOP's
    // existing limit must still apply to every borrowed required member.
    assert_eq!(MAX_JWK_MEMBER_BYTES, 256);
    for mut value in ["x".repeat(256), "é".repeat(128)] {
        for result in required_members_using(&value) {
            assert!(result.is_ok());
        }
        value.push('x');
        for result in required_members_using(&value) {
            assert_eq!(
                result.err().map(IdentityReason::from),
                Some(IdentityReason::from(SiopVerifierError::SubjectMismatch)),
            );
        }
    }
}

fn required_members_using(value: &str) -> [Result<String, SiopVerifierError>; 5] {
    [
        jwk_thumbprint("EC", value, "x", Some("y")),
        jwk_thumbprint("EC", "P-256", value, Some("y")),
        jwk_thumbprint("EC", "P-256", "x", Some(value)),
        jwk_thumbprint("OKP", value, "x", None),
        jwk_thumbprint("OKP", "Ed25519", value, None),
    ]
}
