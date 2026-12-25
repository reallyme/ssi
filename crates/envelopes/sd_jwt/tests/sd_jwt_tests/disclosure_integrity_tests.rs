// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    process_sd_jwt_payload, SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtProcessingPolicy,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use serde_json::json;

const PARENT_SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
const CHILD_SALT: &str = "ZmVkY2JhOTg3NjU0MzIxMA";

#[test]
fn payload_processing_rejects_over_limit_before_decoding_disclosures() {
    let disclosures = (0..=reallyme_sd_jwt::MAX_SD_JWT_DISCLOSURES)
        .map(|_| String::new())
        .collect::<Vec<_>>();
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&json!({})),
            &disclosures,
            SdJwtProcessingPolicy::default()
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(SdJwtEnvelopeError::TooManyDisclosures)),
    );
}

#[test]
fn nested_disclosure_requires_its_authenticated_parent_and_exact_encoded_bytes(
) -> Result<(), SdJwtEnvelopeError> {
    let child = create_object_property_disclosure(
        CHILD_SALT,
        "locality",
        LegacyJsonValue::from_json_value(&json!("Valletta")),
    )?;
    let child_digest = digest_disclosure(child.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let parent = create_object_property_disclosure(
        PARENT_SALT,
        "address",
        LegacyJsonValue::from_json_value(&json!({"country": "MT", "_sd": [child_digest]})),
    )?;
    let parent_digest = digest_disclosure(parent.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let issuer_payload = json!({"_sd_alg": "sha-256", "_sd": [parent_digest]});
    let policy = SdJwtProcessingPolicy::default();

    for ordered in [
        [parent.encoded().to_owned(), child.encoded().to_owned()],
        [child.encoded().to_owned(), parent.encoded().to_owned()],
    ] {
        assert_eq!(
            process_sd_jwt_payload(
                LegacyJsonValue::from_json_value(&issuer_payload),
                &ordered,
                policy
            )?
            .to_json_value(),
            json!({"address": {"country": "MT", "locality": "Valletta"}})
        );
    }
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&issuer_payload),
            &[child.encoded().to_owned()],
            policy
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::UnmatchedDisclosure
        ))
    );
    assert_eq!(
        process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&issuer_payload),
            &[parent.encoded().to_owned()],
            policy
        )?
        .to_json_value(),
        json!({"address": {"country": "MT"}})
    );

    for (salt, name, value) in [
        (PARENT_SALT, "locality", "Valletta"),
        (CHILD_SALT, "other", "Valletta"),
        (CHILD_SALT, "locality", "Other"),
    ] {
        let substituted = create_object_property_disclosure(
            salt,
            name,
            LegacyJsonValue::from_json_value(&json!(value)),
        )?;
        assert_eq!(
            (process_sd_jwt_payload(
                LegacyJsonValue::from_json_value(&issuer_payload),
                &[
                    parent.encoded().to_owned(),
                    substituted.encoded().to_owned()
                ],
                policy
            ))
            .err()
            .map(IdentityReason::from),
            Some(IdentityReason::from(
                SdJwtEnvelopeError::UnmatchedDisclosure
            ))
        );
    }

    // A digest appearing in both the authenticated issuer payload and a
    // revealed parent would otherwise give the same disclosure two positions.
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&json!({"_sd": [parent_digest, child_digest]})),
            &[parent.encoded().to_owned(), child.encoded().to_owned()],
            policy
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(SdJwtEnvelopeError::DuplicateDigest))
    );
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&issuer_payload),
            &[parent.encoded().to_owned(), parent.encoded().to_owned()],
            policy
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::DuplicateDisclosure
        ))
    );
    Ok(())
}

#[test]
fn reconstruction_preserves_array_order_and_rejects_object_collisions(
) -> Result<(), SdJwtEnvelopeError> {
    let first =
        create_array_element_disclosure(PARENT_SALT, LegacyJsonValue::from_json_value(&json!(1)))?;
    let last =
        create_array_element_disclosure(CHILD_SALT, LegacyJsonValue::from_json_value(&json!(3)))?;
    let first_digest = digest_disclosure(first.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let last_digest = digest_disclosure(last.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let payload = json!({"items": [{"...": first_digest}, 2, {"...": last_digest}]});
    let policy = SdJwtProcessingPolicy::default();
    assert_eq!(
        process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&payload),
            &[last.encoded().to_owned(), first.encoded().to_owned()],
            policy,
        )?
        .to_json_value(),
        json!({"items": [1, 2, 3]})
    );
    assert_eq!(
        process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(&payload),
            &[last.encoded().to_owned()],
            policy
        )?
        .to_json_value(),
        json!({"items": [2, 3]})
    );
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(
                &json!({"_sd": [first_digest], "items": [{"...": first_digest}]})
            ),
            &[],
            policy,
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(SdJwtEnvelopeError::DuplicateDigest))
    );

    let first = create_object_property_disclosure(
        PARENT_SALT,
        "name",
        LegacyJsonValue::from_json_value(&json!(1)),
    )?;
    let second = create_object_property_disclosure(
        CHILD_SALT,
        "name",
        LegacyJsonValue::from_json_value(&json!(2)),
    )?;
    let first_digest = digest_disclosure(first.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let second_digest = digest_disclosure(second.encoded(), SdJwtHashAlgorithm::Sha256)?;
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(
                &json!({"profile": {"name": 0, "_sd": [first_digest]}})
            ),
            &[first.encoded().to_owned()],
            policy,
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::ConflictingDisclosureClaim
        ))
    );
    assert_eq!(
        (process_sd_jwt_payload(
            LegacyJsonValue::from_json_value(
                &json!({"profile": {"_sd": [first_digest, second_digest]}})
            ),
            &[second.encoded().to_owned(), first.encoded().to_owned()],
            policy,
        ))
        .err()
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::ConflictingDisclosureClaim
        ))
    );
    Ok(())
}
