// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{
    create_object_property_disclosure, digest_disclosure, process_sd_jwt_payload,
    SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtProcessingPolicy,
};
use serde_json::json;

const PARENT_SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
const CHILD_SALT: &str = "ZmVkY2JhOTg3NjU0MzIxMA";

#[test]
fn nested_disclosure_requires_its_authenticated_parent_and_exact_encoded_bytes(
) -> Result<(), SdJwtEnvelopeError> {
    let child = create_object_property_disclosure(CHILD_SALT, "locality", json!("Valletta"))?;
    let child_digest = digest_disclosure(child.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let parent = create_object_property_disclosure(
        PARENT_SALT,
        "address",
        json!({"country": "MT", "_sd": [child_digest]}),
    )?;
    let parent_digest = digest_disclosure(parent.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let issuer_payload = json!({"_sd_alg": "sha-256", "_sd": [parent_digest]});
    let policy = SdJwtProcessingPolicy::default();

    for ordered in [
        [parent.encoded().to_owned(), child.encoded().to_owned()],
        [child.encoded().to_owned(), parent.encoded().to_owned()],
    ] {
        assert_eq!(
            process_sd_jwt_payload(issuer_payload.clone(), &ordered, policy)?,
            json!({"address": {"country": "MT", "locality": "Valletta"}})
        );
    }
    assert_eq!(
        process_sd_jwt_payload(
            issuer_payload.clone(),
            &[child.encoded().to_owned()],
            policy
        ),
        Err(SdJwtEnvelopeError::UnmatchedDisclosure)
    );
    assert_eq!(
        process_sd_jwt_payload(
            issuer_payload.clone(),
            &[parent.encoded().to_owned()],
            policy
        )?,
        json!({"address": {"country": "MT"}})
    );

    for (salt, name, value) in [
        (PARENT_SALT, "locality", "Valletta"),
        (CHILD_SALT, "other", "Valletta"),
        (CHILD_SALT, "locality", "Other"),
    ] {
        let substituted = create_object_property_disclosure(salt, name, json!(value))?;
        assert_eq!(
            process_sd_jwt_payload(
                issuer_payload.clone(),
                &[
                    parent.encoded().to_owned(),
                    substituted.encoded().to_owned()
                ],
                policy
            ),
            Err(SdJwtEnvelopeError::UnmatchedDisclosure)
        );
    }

    // A digest appearing in both the authenticated issuer payload and a
    // revealed parent would otherwise give the same disclosure two positions.
    assert_eq!(
        process_sd_jwt_payload(
            json!({"_sd": [parent_digest, child_digest]}),
            &[parent.encoded().to_owned(), child.encoded().to_owned()],
            policy
        ),
        Err(SdJwtEnvelopeError::DuplicateDigest)
    );
    assert_eq!(
        process_sd_jwt_payload(
            issuer_payload,
            &[parent.encoded().to_owned(), parent.encoded().to_owned()],
            policy
        ),
        Err(SdJwtEnvelopeError::DuplicateDisclosure)
    );
    Ok(())
}
