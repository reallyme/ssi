// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use identity_vc_ietf_sd_jwt::{verify_rfc9901_sd_jwt, IetfSdJwtTemporalPolicy, IetfSdJwtVcError};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use serde_json::json;

use super::{encode_disclosure, issuer, legacy_error, signed_artifact, verify_error, NOW, SALT};

#[test]
fn signed_disclosures_preserve_array_slots_and_reject_collisions_in_revealed_objects() {
    let issuer = issuer();
    let (first, first_digest) = encode_disclosure(&json!([SALT, "first"]));
    let (last, last_digest) = encode_disclosure(&json!([SALT, "last"]));
    let (parent, parent_digest) = encode_disclosure(&json!([
        SALT,
        "group",
        {"items": [{"...": first_digest}, "visible", {"...": last_digest}]}
    ]));
    let payload = json!({"_sd": [parent_digest]});
    let artifact = signed_artifact(&issuer, &payload, vec![last.clone(), parent.clone(), first]);
    let verified = verify_rfc9901_sd_jwt(
        &artifact,
        &issuer.jwk,
        &issuer.public,
        &IetfSdJwtTemporalPolicy::new(NOW),
        None,
    )
    .expect("reordered disclosures must verify");
    assert_eq!(
        &serde_json::to_value(verified.resolved_payload()).unwrap(),
        &json!({"group": {"items": ["first", "visible", "last"]}})
    );
    let partial = signed_artifact(&issuer, &payload, vec![last, parent]);
    let verified = verify_rfc9901_sd_jwt(
        &partial,
        &issuer.jwk,
        &issuer.public,
        &IetfSdJwtTemporalPolicy::new(NOW),
        None,
    )
    .expect("an undisclosed array slot is permitted");
    assert_eq!(
        &serde_json::to_value(verified.resolved_payload()).unwrap(),
        &json!({"group": {"items": ["visible", "last"]}})
    );

    let (left, left_digest) = encode_disclosure(&json!([SALT, "name", "first"]));
    let (right, right_digest) = encode_disclosure(&json!([SALT, "name", "second"]));
    for (revealed, disclosures_collide) in [
        (json!({"name": "cleartext", "_sd": [left_digest]}), false),
        (json!({"_sd": [left_digest, right_digest]}), true),
    ] {
        let (container, container_digest) =
            encode_disclosure(&json!([SALT, "group", [{"members": revealed}]]));
        let mut disclosures = vec![left.clone(), container];
        if disclosures_collide {
            disclosures.push(right.clone());
        }
        let artifact = signed_artifact(&issuer, &json!({"_sd": [container_digest]}), disclosures);
        assert!(
            (IdentityReason::from(verify_error(&issuer, &artifact, NOW))
                == IdentityReason::from(IetfSdJwtVcError::DuplicateClaimKey))
        );
        assert!(
            (IdentityReason::from(legacy_error(&issuer, &artifact, NOW))
                == IdentityReason::from(IetfSdJwtVcError::DuplicateClaimKey))
        );
    }
}

#[test]
fn signed_disclosures_reject_duplicate_digests_between_revealed_parents() {
    let issuer = issuer();
    let (_, shared) = encode_disclosure(&json!([SALT, "hidden"]));
    let (first, first_digest) = encode_disclosure(&json!([SALT, "first", [{"...": shared}]]));
    let (second, second_digest) = encode_disclosure(&json!([SALT, "second", [{"...": shared}]]));
    let payload = json!({"_sd": [first_digest, second_digest]});
    for disclosures in [vec![first.clone(), second.clone()], vec![second, first]] {
        let artifact = signed_artifact(&issuer, &payload, disclosures);
        assert!(
            (IdentityReason::from(verify_error(&issuer, &artifact, NOW))
                == IdentityReason::from(IetfSdJwtVcError::InvalidSdClaim))
        );
        assert!(
            (IdentityReason::from(legacy_error(&issuer, &artifact, NOW))
                == IdentityReason::from(IetfSdJwtVcError::InvalidSdClaim))
        );
    }
}
