// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::indexing_slicing)]

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use serde_json::json;

use crate::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    process_sd_jwt_payload, select_sd_jwt_disclosures, select_sd_jwt_disclosures_exact_scope,
    SdJwtClaimPathComponent, SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtProcessingPolicy,
};

#[test]
fn reconstructs_only_the_selected_claim_after_disclosure_round_trip(
) -> Result<(), SdJwtEnvelopeError> {
    let reader = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "reader"
        )),
    )?;
    let writer = create_array_element_disclosure(
        "ZmVkY2JhOTg3NjU0MzIxMA",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "writer"
        )),
    )?;
    let reader_digest = digest_disclosure(reader.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let writer_digest = digest_disclosure(writer.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let roles = create_object_property_disclosure(
        "YWJjZGVmMDEyMzQ1Njc4OQ",
        "roles",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!([{"...": reader_digest}, {"...": writer_digest}]),
        ),
    )?;
    let roles_digest = digest_disclosure(roles.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let payload = json!({"_sd": [roles_digest]});
    let available = vec![
        writer.encoded().to_owned(),
        roles.encoded().to_owned(),
        reader.encoded().to_owned(),
    ];
    let selected = select_sd_jwt_disclosures(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&payload),
        &available,
        &[vec![
            SdJwtClaimPathComponent::Name("roles".to_owned()),
            SdJwtClaimPathComponent::Index(0),
        ]],
        SdJwtProcessingPolicy::default(),
    )?;
    assert_eq!(selected.as_slice(), &[roles.encoded(), reader.encoded()]);
    assert_eq!(
        process_sd_jwt_payload(
            reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&payload),
            selected.as_slice(),
            SdJwtProcessingPolicy::default()
        )?
        .to_json_value(),
        json!({"roles": ["reader"]}),
    );
    Ok(())
}

#[test]
fn exact_scope_rejects_cleartext_sibling_inside_selected_parent() -> Result<(), SdJwtEnvelopeError>
{
    let address = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "address",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!({"street": "Via Roma", "city": "Valletta"}),
        ),
    )?;
    let digest = digest_disclosure(address.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let disclosures = vec![address.encoded().to_owned()];
    let payload = json!({"_sd": [digest]});
    let address_name = SdJwtClaimPathComponent::Name("address".to_owned());
    let path = vec![address_name.clone()];
    let narrow = vec![
        address_name,
        SdJwtClaimPathComponent::Name("street".to_owned()),
    ];

    let result = select_sd_jwt_disclosures_exact_scope(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&payload),
        &disclosures,
        &[narrow],
        SdJwtProcessingPolicy::default(),
    );
    assert!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                SdJwtEnvelopeError::RequestedScopeExceeded
            )))
    );

    let whole_address = select_sd_jwt_disclosures_exact_scope(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&payload),
        &disclosures,
        &[path],
        SdJwtProcessingPolicy::default(),
    )?;
    assert_eq!(whole_address.as_slice(), disclosures.as_slice());
    Ok(())
}

#[test]
fn exact_scope_accepts_concealed_sibling_inside_selected_parent() -> Result<(), SdJwtEnvelopeError>
{
    let street = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "street",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "Via Roma"
        )),
    )?;
    let city = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "city",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "Valletta"
        )),
    )?;
    let street_digest = digest_disclosure(street.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let city_digest = digest_disclosure(city.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let address = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "address",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!({"_sd": [street_digest, city_digest]}),
        ),
    )?;
    let address_digest = digest_disclosure(address.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let disclosures = vec![
        street.encoded().to_owned(),
        city.encoded().to_owned(),
        address.encoded().to_owned(),
    ];
    let selected = select_sd_jwt_disclosures_exact_scope(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!({"_sd": [address_digest]}),
        ),
        &disclosures,
        &[vec![
            SdJwtClaimPathComponent::Name("address".to_owned()),
            SdJwtClaimPathComponent::Name("street".to_owned()),
        ]],
        SdJwtProcessingPolicy::default(),
    )?;
    assert!(
        matches!(selected.as_slice(), [parent, child] if Some(parent) == disclosures.first() && Some(child) == disclosures.get(2))
    );
    Ok(())
}

#[test]
fn exact_scope_rejects_unrequested_array_element_inside_parent() -> Result<(), SdJwtEnvelopeError> {
    let roles = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "roles",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!([
            "reader",
            "administrator"
        ])),
    )?;
    let digest = digest_disclosure(roles.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let disclosures = vec![roles.encoded().to_owned()];
    let first_only = select_sd_jwt_disclosures_exact_scope(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!({"_sd": [digest]}),
        ),
        &disclosures,
        &[vec![
            SdJwtClaimPathComponent::Name("roles".to_owned()),
            SdJwtClaimPathComponent::Index(0),
        ]],
        SdJwtProcessingPolicy::default(),
    );
    assert!(
        ((first_only).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                SdJwtEnvelopeError::RequestedScopeExceeded
            )))
    );
    Ok(())
}

#[test]
fn selects_nested_disclosure_and_its_parent_but_not_sibling() {
    let street = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "street",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "Via Roma"
        )),
    );
    assert!(street.is_ok());
    let sibling = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "family_name",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "Rossi"
        )),
    );
    assert!(sibling.is_ok());
    if let (Ok(street), Ok(sibling)) = (street, sibling) {
        let street_digest = digest_disclosure(street.encoded(), SdJwtHashAlgorithm::Sha256);
        assert!(street_digest.is_ok());
        if let Ok(street_digest) = street_digest {
            let address = create_object_property_disclosure(
                "MDEyMzQ1Njc4OWFiY2RlZg",
                "address",
                reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
                    &json!({"_sd": [street_digest]}),
                ),
            );
            assert!(address.is_ok());
            if let Ok(address) = address {
                let address_digest =
                    digest_disclosure(address.encoded(), SdJwtHashAlgorithm::Sha256);
                let sibling_digest =
                    digest_disclosure(sibling.encoded(), SdJwtHashAlgorithm::Sha256);
                assert!(address_digest.is_ok());
                assert!(sibling_digest.is_ok());
                if let (Ok(address_digest), Ok(sibling_digest)) = (address_digest, sibling_digest) {
                    let disclosures = vec![
                        street.encoded().to_owned(),
                        sibling.encoded().to_owned(),
                        address.encoded().to_owned(),
                    ];
                    let selected = select_sd_jwt_disclosures(
                        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!({"_sd": [address_digest, sibling_digest]})),
                        &disclosures,
                        &[vec![
                            SdJwtClaimPathComponent::Name("address".to_owned()),
                            SdJwtClaimPathComponent::Name("street".to_owned()),
                        ]],
                        SdJwtProcessingPolicy::default(),
                    );
                    assert!(selected.is_ok());
                    if let Ok(selected) = selected {
                        assert!(
                            matches!(selected.as_slice(), [parent, child] if Some(parent) == disclosures.first() && Some(child) == disclosures.get(2))
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn wildcard_array_path_selects_each_disclosed_element() {
    let first = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "reader"
        )),
    );
    let second = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
            "writer"
        )),
    );
    assert!(first.is_ok());
    assert!(second.is_ok());
    if let (Ok(first), Ok(second)) = (first, second) {
        let first_digest = digest_disclosure(first.encoded(), SdJwtHashAlgorithm::Sha256);
        let second_digest = digest_disclosure(second.encoded(), SdJwtHashAlgorithm::Sha256);
        assert!(first_digest.is_ok());
        assert!(second_digest.is_ok());
        if let (Ok(first_digest), Ok(second_digest)) = (first_digest, second_digest) {
            let disclosures = vec![second.encoded().to_owned(), first.encoded().to_owned()];
            let selected = select_sd_jwt_disclosures(
                &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
                    &json!({
                        "roles": [
                            {"...": first_digest},
                            {"...": second_digest}
                        ]
                    }),
                ),
                &disclosures,
                &[vec![
                    SdJwtClaimPathComponent::Name("roles".to_owned()),
                    SdJwtClaimPathComponent::All,
                ]],
                SdJwtProcessingPolicy::default(),
            );
            assert!(selected.is_ok());
            if let Ok(selected) = selected {
                assert_eq!(selected.as_slice(), disclosures);
            }
        }
    }
}

#[test]
fn array_indices_ignore_decoy_placeholders() {
    let first = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!("US")),
    );
    let second = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!("CA")),
    );
    assert!(first.is_ok());
    assert!(second.is_ok());
    if let (Ok(first), Ok(second)) = (first, second) {
        let first_digest = digest_disclosure(first.encoded(), SdJwtHashAlgorithm::Sha256);
        let second_digest = digest_disclosure(second.encoded(), SdJwtHashAlgorithm::Sha256);
        assert!(first_digest.is_ok());
        assert!(second_digest.is_ok());
        if let (Ok(first_digest), Ok(second_digest)) = (first_digest, second_digest) {
            let disclosures = vec![first.encoded().to_owned(), second.encoded().to_owned()];
            let selected = select_sd_jwt_disclosures(
                &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
                    &json!({
                        "nationalities": [
                            {"...": "decoy-digest"},
                            {"...": first_digest},
                            {"...": second_digest}
                        ]
                    }),
                ),
                &disclosures,
                &[vec![
                    SdJwtClaimPathComponent::Name("nationalities".to_owned()),
                    SdJwtClaimPathComponent::Index(1),
                ]],
                SdJwtProcessingPolicy::default(),
            );
            assert!(selected.is_ok());
            if let Ok(selected) = selected {
                assert!(matches!(selected.as_slice(), [only] if Some(only) == disclosures.get(1)));
            }
        }
    }
}

#[test]
fn array_indices_ignore_multiple_decoys_at_every_position() {
    let first = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!("US")),
    );
    let second = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!("CA")),
    );
    assert!(first.is_ok());
    assert!(second.is_ok());
    if let (Ok(first), Ok(second)) = (first, second) {
        let first_digest = digest_disclosure(first.encoded(), SdJwtHashAlgorithm::Sha256);
        let second_digest = digest_disclosure(second.encoded(), SdJwtHashAlgorithm::Sha256);
        assert!(first_digest.is_ok());
        assert!(second_digest.is_ok());
        if let (Ok(first_digest), Ok(second_digest)) = (first_digest, second_digest) {
            let disclosures = vec![first.encoded().to_owned(), second.encoded().to_owned()];
            for decoy_count in 1..=3 {
                for insertion_position in 0..=2 {
                    let mut placeholders = vec![
                        json!({"...": first_digest.clone()}),
                        json!({"...": second_digest.clone()}),
                    ];
                    for decoy_index in 0..decoy_count {
                        placeholders.insert(
                            insertion_position,
                            json!({"...": format!("decoy-{insertion_position}-{decoy_index}")}),
                        );
                    }
                    for resolved_index in 0..=1 {
                        let selected = select_sd_jwt_disclosures(
                            &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!({"nationalities": placeholders.clone()})),
                            &disclosures,
                            &[vec![
                                SdJwtClaimPathComponent::Name("nationalities".to_owned()),
                                SdJwtClaimPathComponent::Index(resolved_index),
                            ]],
                            SdJwtProcessingPolicy::default(),
                        );
                        assert!(selected.is_ok());
                        if let Ok(selected) = selected {
                            assert!(
                                matches!(selected.as_slice(), [only] if Some(only) == disclosures.get(resolved_index))
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rejects_unmatched_disclosures_and_empty_paths() {
    let disclosure = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "given_name",
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!("Ada")),
    );
    assert!(disclosure.is_ok());
    if let Ok(disclosure) = disclosure {
        let disclosures = vec![disclosure.encoded().to_owned()];
        let unmatched = select_sd_jwt_disclosures(
            &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
                {}
            )),
            &disclosures,
            &[vec![SdJwtClaimPathComponent::Name("given_name".to_owned())]],
            SdJwtProcessingPolicy::default(),
        );
        assert!(unmatched.is_err());
        let empty_path = select_sd_jwt_disclosures(
            &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(&json!(
                {}
            )),
            &[],
            &[vec![]],
            SdJwtProcessingPolicy::default(),
        );
        assert!(empty_path.is_err());
    }
}

#[test]
fn rejects_requested_path_absent_from_reconstructed_claims() {
    let result = select_sd_jwt_disclosures(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!({"given_name": "Ada"}),
        ),
        &[],
        &[vec![SdJwtClaimPathComponent::Name(
            "family_name".to_owned(),
        )]],
        SdJwtProcessingPolicy::default(),
    );

    assert!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                SdJwtEnvelopeError::RequestedPathNotFound
            )))
    );
}

#[test]
fn cleartext_requested_path_remains_a_valid_empty_selection() {
    let result = select_sd_jwt_disclosures(
        &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &json!({"given_name": "Ada"}),
        ),
        &[],
        &[vec![SdJwtClaimPathComponent::Name("given_name".to_owned())]],
        SdJwtProcessingPolicy::default(),
    );

    assert!(result.is_ok());
    if let Ok(selected) = result {
        assert!(selected.is_empty());
    }
}

#[test]
fn rejects_invalid_protobuf_claims_before_disclosure_or_resolution() {
    use reallyme_ssi_proto::generated::legacy_json::{
        __buffa::oneof::legacy_json_value::Kind, LegacyJsonMember, LegacyJsonObject,
        LegacyJsonValue,
    };

    let member = LegacyJsonMember::default()
        .with_name("role".to_owned())
        .with_value(LegacyJsonValue::from("user".to_owned()));
    let duplicate = LegacyJsonObject::default().with_members(vec![
        member.clone(),
        member.with_value(LegacyJsonValue::from("admin".to_owned())),
    ]);
    let missing = LegacyJsonObject::default().with_members(vec![LegacyJsonMember::default()]);
    for invalid in [
        LegacyJsonValue::default(),
        LegacyJsonValue::default().with_kind(Kind::NullValue(false)),
        LegacyJsonValue::default().with_kind(Kind::RealValue(f64::NAN)),
        LegacyJsonValue::from(duplicate),
        LegacyJsonValue::from(missing),
    ] {
        let mut claims = LegacyJsonObject::default();
        claims.insert("nested".to_owned(), invalid);
        let payload = LegacyJsonValue::from(claims);
        assert!(matches!(
            create_array_element_disclosure("MDEyMzQ1Njc4OWFiY2RlZg", payload.clone()),
            Err(SdJwtEnvelopeError::InvalidDisclosureFormat)
        ));
        assert!(matches!(
            process_sd_jwt_payload(payload, &[], SdJwtProcessingPolicy::default()),
            Err(SdJwtEnvelopeError::InvalidIssuerJwt)
        ));
    }
}
