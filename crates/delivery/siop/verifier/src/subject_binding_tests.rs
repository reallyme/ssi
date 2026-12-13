// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{jwk_thumbprint, ThumbprintMembers, MAX_JWK_MEMBER_BYTES};
use crate::SiopVerifierError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn okp_thumbprint_matches_rfc8037_vector() {
    // RFC 8037 Appendix A.3.
    let thumbprint = jwk_thumbprint(&ThumbprintMembers {
        kty: "OKP",
        crv: "Ed25519",
        x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        y: None,
    })
    .unwrap();
    assert_eq!(thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
}

#[test]
fn thumbprint_rejects_inconsistent_key_shapes() {
    let ec_without_y = ThumbprintMembers {
        kty: "EC",
        crv: "P-256",
        x: "x",
        y: None,
    };
    assert!(
        ((jwk_thumbprint(&ec_without_y))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(SiopVerifierError::SubjectMismatch)))
    );

    let okp_with_y = ThumbprintMembers {
        kty: "OKP",
        crv: "Ed25519",
        x: "x",
        y: Some("y"),
    };
    assert!(
        ((jwk_thumbprint(&okp_with_y))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(SiopVerifierError::SubjectMismatch)))
    );

    let empty_member = ThumbprintMembers {
        kty: "OKP",
        crv: "",
        x: "x",
        y: None,
    };
    assert!(
        ((jwk_thumbprint(&empty_member))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(SiopVerifierError::SubjectMismatch)))
    );
}

#[test]
fn thumbprint_keeps_the_siop_member_byte_limit() {
    // The shared primitive admits larger members for other protocols. SIOP's
    // existing limit must still apply to every borrowed required member.
    assert_eq!(MAX_JWK_MEMBER_BYTES, 256);
    for mut value in ["x".repeat(256), "é".repeat(128)] {
        for members in required_members_using(&value) {
            assert!(jwk_thumbprint(&members).is_ok());
        }
        value.push('x');
        for members in required_members_using(&value) {
            assert_eq!(
                jwk_thumbprint(&members).err().map(IdentityReason::from),
                Some(IdentityReason::from(SiopVerifierError::SubjectMismatch)),
            );
        }
    }
}

fn required_members_using(value: &str) -> [ThumbprintMembers<'_>; 5] {
    [
        ThumbprintMembers {
            kty: "EC",
            crv: value,
            x: "x",
            y: Some("y"),
        },
        ThumbprintMembers {
            kty: "EC",
            crv: "P-256",
            x: value,
            y: Some("y"),
        },
        ThumbprintMembers {
            kty: "EC",
            crv: "P-256",
            x: "x",
            y: Some(value),
        },
        ThumbprintMembers {
            kty: "OKP",
            crv: value,
            x: "x",
            y: None,
        },
        ThumbprintMembers {
            kty: "OKP",
            crv: "Ed25519",
            x: value,
            y: None,
        },
    ]
}
