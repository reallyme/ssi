// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::indexing_slicing)]

use reallyme_ssi_proto::generated::json::JsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use serde_json::json;

use crate::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    process_sd_jwt_payload, select_sd_jwt_disclosures, select_sd_jwt_disclosures_exact_scope,
    SdJwtClaimPathComponent, SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtProcessingPolicy,
};

#[allow(clippy::expect_used)]
fn claim_fixture(value: serde_json::Value) -> JsonValue {
    serde_json::from_value(value).expect("valid disclosure fixture")
}

#[test]
fn reconstructs_only_the_selected_claim_after_disclosure_round_trip(
) -> Result<(), SdJwtEnvelopeError> {
    let reader = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        JsonValue::from("reader".to_owned()),
    )?;
    let writer = create_array_element_disclosure(
        "ZmVkY2JhOTg3NjU0MzIxMA",
        JsonValue::from("writer".to_owned()),
    )?;
    let reader_digest = digest_disclosure(reader.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let writer_digest = digest_disclosure(writer.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let roles = create_object_property_disclosure(
        "YWJjZGVmMDEyMzQ1Njc4OQ",
        "roles",
        claim_fixture(json!([{"...": reader_digest}, {"...": writer_digest}])),
    )?;
    let roles_digest = digest_disclosure(roles.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let payload = json!({"_sd": [roles_digest]});
    let available = vec![
        writer.encoded().to_owned(),
        roles.encoded().to_owned(),
        reader.encoded().to_owned(),
    ];
    let selected = select_sd_jwt_disclosures(
        &claim_fixture(payload.clone()),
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
            claim_fixture(payload.clone()),
            selected.as_slice(),
            SdJwtProcessingPolicy::default()
        )?,
        claim_fixture(json!({"roles": ["reader"]})),
    );
    Ok(())
}

#[test]
fn exact_scope_rejects_cleartext_sibling_inside_selected_parent() -> Result<(), SdJwtEnvelopeError>
{
    let address = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "address",
        claim_fixture(json!({"street": "Via Roma", "city": "Valletta"})),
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
        &claim_fixture(payload.clone()),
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
        &claim_fixture(payload.clone()),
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
        JsonValue::from("Via Roma".to_owned()),
    )?;
    let city = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "city",
        JsonValue::from("Valletta".to_owned()),
    )?;
    let street_digest = digest_disclosure(street.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let city_digest = digest_disclosure(city.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let address = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "address",
        claim_fixture(json!({"_sd": [street_digest, city_digest]})),
    )?;
    let address_digest = digest_disclosure(address.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let disclosures = vec![
        street.encoded().to_owned(),
        city.encoded().to_owned(),
        address.encoded().to_owned(),
    ];
    let selected = select_sd_jwt_disclosures_exact_scope(
        &claim_fixture(json!({"_sd": [address_digest]})),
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
        claim_fixture(json!(["reader", "administrator"])),
    )?;
    let digest = digest_disclosure(roles.encoded(), SdJwtHashAlgorithm::Sha256)?;
    let disclosures = vec![roles.encoded().to_owned()];
    let first_only = select_sd_jwt_disclosures_exact_scope(
        &claim_fixture(json!({"_sd": [digest]})),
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
        JsonValue::from("Via Roma".to_owned()),
    );
    assert!(street.is_ok());
    let sibling = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "family_name",
        JsonValue::from("Rossi".to_owned()),
    );
    assert!(sibling.is_ok());
    if let (Ok(street), Ok(sibling)) = (street, sibling) {
        let street_digest = digest_disclosure(street.encoded(), SdJwtHashAlgorithm::Sha256);
        assert!(street_digest.is_ok());
        if let Ok(street_digest) = street_digest {
            let address = create_object_property_disclosure(
                "MDEyMzQ1Njc4OWFiY2RlZg",
                "address",
                claim_fixture(json!({"_sd": [street_digest]})),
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
                        &claim_fixture(json!({"_sd": [address_digest, sibling_digest]})),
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
        JsonValue::from("reader".to_owned()),
    );
    let second = create_array_element_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        JsonValue::from("writer".to_owned()),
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
                &claim_fixture(json!({
                    "roles": [
                        {"...": first_digest},
                        {"...": second_digest}
                    ]
                })),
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
    let first =
        create_array_element_disclosure("MDEyMzQ1Njc4OWFiY2RlZg", JsonValue::from("US".to_owned()));
    let second =
        create_array_element_disclosure("MDEyMzQ1Njc4OWFiY2RlZg", JsonValue::from("CA".to_owned()));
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
                &claim_fixture(json!({
                    "nationalities": [
                        {"...": "decoy-digest"},
                        {"...": first_digest},
                        {"...": second_digest}
                    ]
                })),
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
    let first =
        create_array_element_disclosure("MDEyMzQ1Njc4OWFiY2RlZg", JsonValue::from("US".to_owned()));
    let second =
        create_array_element_disclosure("MDEyMzQ1Njc4OWFiY2RlZg", JsonValue::from("CA".to_owned()));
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
                            &claim_fixture(json!({"nationalities": placeholders.clone()})),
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
        JsonValue::from("Ada".to_owned()),
    );
    assert!(disclosure.is_ok());
    if let Ok(disclosure) = disclosure {
        let disclosures = vec![disclosure.encoded().to_owned()];
        let unmatched = select_sd_jwt_disclosures(
            &claim_fixture(json!({})),
            &disclosures,
            &[vec![SdJwtClaimPathComponent::Name("given_name".to_owned())]],
            SdJwtProcessingPolicy::default(),
        );
        assert!(unmatched.is_err());
        let empty_path = select_sd_jwt_disclosures(
            &claim_fixture(json!({})),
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
        &claim_fixture(json!({"given_name": "Ada"})),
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
        &claim_fixture(json!({"given_name": "Ada"})),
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
    use reallyme_ssi_proto::generated::json::{
        __buffa::oneof::json_value::Kind, JsonMember, JsonObject,
    };

    let member = JsonMember::default()
        .with_name("role".to_owned())
        .with_value(JsonValue::from("user".to_owned()));
    let duplicate = JsonObject::default().with_members(vec![
        member.clone(),
        member.with_value(JsonValue::from("admin".to_owned())),
    ]);
    let missing = JsonObject::default().with_members(vec![JsonMember::default()]);
    for invalid in [
        JsonValue::default(),
        JsonValue::default().with_kind(Kind::NullValue(false)),
        JsonValue::default().with_kind(Kind::RealValue(f64::NAN)),
        JsonValue::from(duplicate),
        JsonValue::from(missing),
    ] {
        let mut claims = JsonObject::default();
        claims.insert("nested".to_owned(), invalid);
        let payload = JsonValue::from(claims);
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
