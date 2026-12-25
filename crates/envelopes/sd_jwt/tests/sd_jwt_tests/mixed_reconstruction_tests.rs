// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    verify_sd_jwt, Disclosure, SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtVerificationOptions,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use serde_json::{json, Value};

use super::{gen_ed25519, sign_dc_sd_jwt, TestKey, VERIFY_NOW_UNIX};

const SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
const VCT: &str = "urn:example:mixed-claims";

#[test]
fn signed_mixed_tree_matches_the_reference_for_every_disclosure_subset_and_order(
) -> Result<(), SdJwtEnvelopeError> {
    let issuer = gen_ed25519();
    let city = create_object_property_disclosure(
        SALT,
        "city",
        LegacyJsonValue::from_json_value(&json!("Valletta")),
    )?;
    // The nested 'cnf' is an ordinary application member. Its top-level
    // counterpart remains issuer-controlled.
    let slot = create_array_element_disclosure(
        SALT,
        LegacyJsonValue::from_json_value(&json!({"cnf": true, "_sd": [digest(&city)?]})),
    )?;
    let group = create_object_property_disclosure(
        SALT,
        "group",
        LegacyJsonValue::from_json_value(
            &json!({"items": ["before", {"...": digest(&slot)?}, ["after"]]}),
        ),
    )?;
    let payload = json!({"vct": VCT, "_sd_alg": "sha-256", "_sd": [digest(&group)?]});
    let options = SdJwtVerificationOptions::new(VERIFY_NOW_UNIX);

    for group_present in [false, true] {
        for slot_present in [false, true] {
            for city_present in [false, true] {
                let expected = reference_claims(group_present, slot_present, city_present);
                for order in [
                    [
                        (&group, group_present),
                        (&slot, slot_present),
                        (&city, city_present),
                    ],
                    [
                        (&group, group_present),
                        (&city, city_present),
                        (&slot, slot_present),
                    ],
                    [
                        (&slot, slot_present),
                        (&group, group_present),
                        (&city, city_present),
                    ],
                    [
                        (&slot, slot_present),
                        (&city, city_present),
                        (&group, group_present),
                    ],
                    [
                        (&city, city_present),
                        (&group, group_present),
                        (&slot, slot_present),
                    ],
                    [
                        (&city, city_present),
                        (&slot, slot_present),
                        (&group, group_present),
                    ],
                ] {
                    let disclosures: Vec<String> = order
                        .into_iter()
                        .filter(|(_, present)| *present)
                        .map(|(disclosure, _)| disclosure.encoded().to_owned())
                        .collect();
                    let compact = sign_dc_sd_jwt(&issuer, &payload, &disclosures);
                    let result = verify_sd_jwt(&compact, &issuer.jwk, &issuer.public, &options);
                    if let Ok(expected) = &expected {
                        assert_eq!(&result?.resolved_payload().to_json_value(), expected);
                    } else {
                        assert_eq!(
                            (result.err()).map(IdentityReason::from),
                            Some(IdentityReason::from(
                                SdJwtEnvelopeError::UnmatchedDisclosure
                            ))
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

// Describe the output by ancestor presence rather than by the verifier's
// retry order, digest index, or reconstruction logic.
fn reference_claims(group: bool, slot: bool, city: bool) -> Result<Value, SdJwtEnvelopeError> {
    match (group, slot, city) {
        (false, false, false) => Ok(json!({"vct": VCT})),
        (true, false, false) => Ok(json!({"vct": VCT, "group": {"items": ["before", ["after"]]}})),
        (true, true, false) => {
            Ok(json!({"vct": VCT, "group": {"items": ["before", {"cnf": true}, ["after"]]}}))
        }
        (true, true, true) => Ok(
            json!({"vct": VCT, "group": {"items": ["before", {"cnf": true, "city": "Valletta"}, ["after"]]}}),
        ),
        _ => Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    }
}

#[test]
fn signed_envelopes_reject_reserved_metadata_outside_its_structural_position(
) -> Result<(), SdJwtEnvelopeError> {
    let issuer = gen_ed25519();
    for (value, error) in [
        (
            json!({"child": {"...": "d"}}),
            SdJwtEnvelopeError::InvalidReservedClaimPlacement,
        ),
        (
            json!({"items": [{"...": "d", "visible": true}]}),
            SdJwtEnvelopeError::InvalidReservedClaimPlacement,
        ),
        (
            json!({"items": [{"_sd_alg": "sha-256"}]}),
            SdJwtEnvelopeError::InvalidReservedClaimPlacement,
        ),
        (
            json!({"items": [{"...": false}]}),
            SdJwtEnvelopeError::InvalidDigestPlaceholder,
        ),
        (
            json!({"items": [{"_sd": [false]}]}),
            SdJwtEnvelopeError::InvalidDigestPlaceholder,
        ),
    ] {
        let group = create_object_property_disclosure(
            SALT,
            "group",
            LegacyJsonValue::from_json_value(&value),
        )?;
        assert_signed_error(
            &issuer,
            &json!({"vct": VCT, "_sd": [digest(&group)?]}),
            &[group.encoded().to_owned()],
            error,
        );
    }

    for value in [json!({"...": "d"}), json!({"_sd_alg": "sha-256"})] {
        // The disclosure's value is traversed as a nested subtree. It
        // cannot reuse the syntax of the slot that authenticates it.
        let slot = create_array_element_disclosure(SALT, LegacyJsonValue::from_json_value(&value))?;
        assert_signed_error(
            &issuer,
            &json!({"vct": VCT, "items": [{"...": digest(&slot)?}]}),
            &[slot.encoded().to_owned()],
            SdJwtEnvelopeError::InvalidReservedClaimPlacement,
        );
    }
    Ok(())
}

fn assert_signed_error(
    issuer: &TestKey,
    payload: &Value,
    disclosures: &[String],
    expected: SdJwtEnvelopeError,
) {
    let compact = sign_dc_sd_jwt(issuer, payload, disclosures);
    assert_eq!(
        verify_sd_jwt(
            &compact,
            &issuer.jwk,
            &issuer.public,
            &SdJwtVerificationOptions::new(VERIFY_NOW_UNIX),
        )
        .err(),
        Some(expected)
    );
}

fn digest(disclosure: &Disclosure) -> Result<String, SdJwtEnvelopeError> {
    digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256)
}
