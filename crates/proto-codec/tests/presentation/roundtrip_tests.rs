// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! VP protobuf codec tests.

#![allow(missing_docs)]
#![allow(clippy::panic)]

use std::collections::BTreeMap;

use reallyme_ssi_proto_codec::presentation::{
    decode_presentation_proto, decode_presentation_proto_brotli, decode_proto,
    encode_presentation_proto, encode_presentation_proto_brotli, encode_proto, json_to_proto,
    presentation_to_proto, presentation_to_proto_json, proto_json_to_presentation,
    proto_to_presentation, VpProtoError, MAX_MDOC_DEVICE_RESPONSE_BYTES,
    MAX_PRESENTATION_PROTO_JSON_BYTES, MAX_PRESENTATION_PROTO_MESSAGE_BYTES,
};
use reallyme_vp_core::{
    ClaimDisclosure, CredentialReference, CredentialStatusRef, DisclosureMode, MdocPresentation,
    Presentation, PresentationFreshness, QeaaVerifierHints, Range, SdJwtVcPresentation,
    StatusPurpose, ValueSet, ZkCommonRootPresentation, ZkCredentialPresentation, ZkPersonaEvidence,
    ZkPersonaMode, ZkPersonaPresentation, ZkPreparedPersonaEvidence, ZkPresentation, ZkProof,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn sd_jwt_presentation() -> Presentation {
    Presentation::SdJwtVc(Box::new(SdJwtVcPresentation {
        sd_jwt: "header.payload.signature".to_owned(),
        disclosures: vec!["disclosure-1".to_owned(), "disclosure-2".to_owned()],
        kb_jwt: Some("kb.header.payload.signature".to_owned()),
        vct: Some("eu.pid.v1".to_owned()),
        envelope_hash: Some([7u8; 32]),
    }))
}

fn zk_presentation() -> Presentation {
    let mut public_inputs = BTreeMap::new();
    public_inputs.insert("age_over_18".to_owned(), vec![1]);

    Presentation::Zk(Box::new(ZkPresentation::Credential(
        ZkCredentialPresentation {
            freshness: PresentationFreshness {
                challenge: [1u8; 32],
                audience_hash: [2u8; 32],
                expiry_unix: 1_700_000_000,
            },
            credential: CredentialReference {
                envelope_hash: [3u8; 32],
                issuer_did: "did:me:test".to_owned(),
                status: CredentialStatusRef {
                    status_list_url: "https://issuer.example/status/1".to_owned(),
                    status_list_id: [4u8; 32],
                    status_list_index: 42,
                    purpose: StatusPurpose::Revocation,
                },
            },
            disclosures: vec![
                ClaimDisclosure {
                    claim_path: "/age".to_owned(),
                    mode: DisclosureMode::Gte,
                    revealed_value: None,
                    threshold: Some(18),
                    range: None,
                    set: None,
                },
                ClaimDisclosure {
                    claim_path: "/country".to_owned(),
                    mode: DisclosureMode::MemberOfSet,
                    revealed_value: None,
                    threshold: None,
                    range: None,
                    set: Some(ValueSet {
                        values: vec![b"MT".to_vec(), b"DE".to_vec()],
                    }),
                },
                ClaimDisclosure {
                    claim_path: "/income".to_owned(),
                    mode: DisclosureMode::Range,
                    revealed_value: None,
                    threshold: None,
                    range: Some(Range { min: 100, max: 200 }),
                    set: None,
                },
            ],
            zk_proof: ZkProof {
                circuit_id: "pid-age".to_owned(),
                circuit_version: "1".to_owned(),
                vk_id: "vk-1".to_owned(),
                proof_bytes: vec![9, 8, 7],
                public_inputs,
                proof_suite: reallyme_vp_core::ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa,
                artifact_manifest_sha256: [9_u8; 32],
            },
            qeaa: Some(QeaaVerifierHints {
                required: true,
                audit_report_hash: Some([8u8; 32]),
                max_status_age_seconds: 3_600,
            }),
        },
    )))
}

#[test]
fn sd_jwt_presentation_round_trips_through_proto_bytes() -> Result<(), VpProtoError> {
    let presentation = sd_jwt_presentation();

    let encoded = encode_presentation_proto(&presentation)?;
    let decoded = decode_presentation_proto(&encoded)?;

    assert_eq!(decoded, presentation);
    Ok(())
}

#[test]
fn zk_presentation_round_trips_through_proto_json_and_brotli() -> Result<(), VpProtoError> {
    let presentation = zk_presentation();

    let json = presentation_to_proto_json(&presentation)?;
    let from_json = proto_json_to_presentation(&json)?;
    assert_eq!(from_json, presentation);

    let compressed = encode_presentation_proto_brotli(&presentation)?;
    let decompressed = decode_presentation_proto_brotli(&compressed)?;
    assert_eq!(decompressed, presentation);
    Ok(())
}

#[test]
fn credential_keeps_v1_wire_shape_and_rejects_mixed_profiles() -> Result<(), VpProtoError> {
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::{
        presentation, zk_presentation,
    };

    let original = zk_presentation();
    let mut proto = presentation_to_proto(&original)?;
    {
        let Some(presentation::Kind::Zk(zk)) = proto.kind.as_mut() else {
            return Err(VpProtoError::MissingField);
        };
        assert!(zk.additional_profile.is_none());
        assert!(zk.freshness.as_option().is_some());
        assert!(zk.credential.as_option().is_some());
        assert!(zk.zk_proof.as_option().is_some());
    }
    assert_eq!(decode_presentation_proto(&encode_proto(&proto)?)?, original);

    let Some(presentation::Kind::Zk(zk)) = proto.kind.as_mut() else {
        return Err(VpProtoError::MissingField);
    };
    zk.additional_profile = Some(zk_presentation::AdditionalProfile::Persona(Box::default()));
    assert_eq!(
        proto_to_presentation(&proto),
        Err(VpProtoError::InvalidEnumValue)
    );
    assert_eq!(
        decode_presentation_proto(&encode_proto(&proto)?),
        Err(VpProtoError::InvalidEnumValue)
    );
    Ok(())
}

#[test]
fn persona_and_common_root_are_distinct_proto_variants() -> Result<(), VpProtoError> {
    let persona = Presentation::Zk(Box::new(ZkPresentation::Persona(ZkPersonaPresentation {
        freshness: PresentationFreshness {
            challenge: [1; 32],
            audience_hash: [2; 32],
            expiry_unix: 1_700_000_000,
        },
        mode: ZkPersonaMode::Private,
        disclosures: Vec::new(),
        evidence: ZkPersonaEvidence::RequestBound {
            proof_package: vec![1, 2, 3],
        },
    })));
    let common_root = Presentation::Zk(Box::new(ZkPresentation::CommonRoot(
        ZkCommonRootPresentation {
            freshness: PresentationFreshness {
                challenge: [3; 32],
                audience_hash: [4; 32],
                expiry_unix: 1_700_000_000,
            },
            mode: ZkPersonaMode::Public,
            disclosures: Vec::new(),
            proof_package: vec![4, 5, 6],
        },
    )));
    for presentation in [persona, common_root] {
        let bytes = encode_presentation_proto(&presentation)?;
        assert_eq!(decode_presentation_proto(&bytes)?, presentation);
        let json = presentation_to_proto_json(&presentation)?;
        assert_eq!(proto_json_to_presentation(&json)?, presentation);
        assert!(!json.contains("statusListIndex"));
    }
    Ok(())
}

#[test]
fn prepared_persona_roundtrip_preserves_independent_authentication_parts(
) -> Result<(), VpProtoError> {
    let prepared = Presentation::Zk(Box::new(ZkPresentation::Persona(ZkPersonaPresentation {
        freshness: PresentationFreshness {
            challenge: [1; 32],
            audience_hash: [2; 32],
            expiry_unix: 1_700_000_000,
        },
        mode: ZkPersonaMode::Private,
        disclosures: Vec::new(),
        evidence: ZkPersonaEvidence::Prepared(ZkPreparedPersonaEvidence {
            prepared_evidence_package: vec![3; 8],
            current_state_package: vec![4; 8],
            verifier_request: vec![5; 8],
            holder_authentication: vec![6; 8],
            holder_public_key: [7; 64],
            holder_signature: [8; 64],
        }),
    })));
    let bytes = encode_presentation_proto(&prepared)?;
    assert_eq!(decode_presentation_proto(&bytes)?, prepared);
    let json = presentation_to_proto_json(&prepared)?;
    assert_eq!(proto_json_to_presentation(&json)?, prepared);
    let mut protobuf = presentation_to_proto(&prepared)?;
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::{
        presentation, zk_persona_presentation, zk_presentation,
    };
    {
        let Some(presentation::Kind::Zk(zk)) = protobuf.kind.as_mut() else {
            return Err(VpProtoError::MissingField);
        };
        let Some(zk_presentation::AdditionalProfile::Persona(persona)) =
            zk.additional_profile.as_mut()
        else {
            return Err(VpProtoError::MissingField);
        };
        let Some(zk_persona_presentation::Evidence::Prepared(value)) = persona.evidence.as_mut()
        else {
            return Err(VpProtoError::MissingField);
        };
        value.holder_public_key = vec![7; 31].into();
    }
    assert_eq!(
        proto_to_presentation(&protobuf),
        Err(VpProtoError::InvalidBytesLen)
    );
    let Some(presentation::Kind::Zk(zk)) = protobuf.kind.as_mut() else {
        return Err(VpProtoError::MissingField);
    };
    let Some(zk_presentation::AdditionalProfile::Persona(persona)) = zk.additional_profile.as_mut()
    else {
        return Err(VpProtoError::MissingField);
    };
    let Some(zk_persona_presentation::Evidence::Prepared(value)) = persona.evidence.as_mut() else {
        return Err(VpProtoError::MissingField);
    };
    value.holder_public_key = vec![7; 32].into();
    value.current_state_package = Default::default();
    assert_eq!(
        proto_to_presentation(&protobuf),
        Err(VpProtoError::MissingField)
    );
    Ok(())
}

#[test]
fn persona_mode_and_proof_package_fail_closed() -> Result<(), VpProtoError> {
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::{
        presentation, zk_persona_presentation, zk_presentation,
    };
    let presentation = Presentation::Zk(Box::new(ZkPresentation::Persona(ZkPersonaPresentation {
        freshness: PresentationFreshness {
            challenge: [1; 32],
            audience_hash: [2; 32],
            expiry_unix: 1_700_000_000,
        },
        mode: ZkPersonaMode::Private,
        disclosures: Vec::new(),
        evidence: ZkPersonaEvidence::RequestBound {
            proof_package: vec![1],
        },
    })));
    let mut proto = presentation_to_proto(&presentation)?;
    {
        let Some(presentation::Kind::Zk(zk)) = proto.kind.as_mut() else {
            return Err(VpProtoError::MissingField);
        };
        let Some(zk_presentation::AdditionalProfile::Persona(persona)) =
            zk.additional_profile.as_mut()
        else {
            return Err(VpProtoError::MissingField);
        };
        persona.mode = Default::default();
    }
    assert_eq!(
        proto_to_presentation(&proto),
        Err(VpProtoError::InvalidEnumValue)
    );
    let Some(presentation::Kind::Zk(zk)) = proto.kind.as_mut() else {
        return Err(VpProtoError::MissingField);
    };
    let Some(zk_presentation::AdditionalProfile::Persona(persona)) = zk.additional_profile.as_mut()
    else {
        return Err(VpProtoError::MissingField);
    };
    persona.mode = buffa::EnumValue::from(
        reallyme_ssi_proto::generated::proto::identity::presentation::v1::ZkPersonaMode::Private,
    );
    let Some(zk_persona_presentation::Evidence::RequestBoundProofPackage(proof_package)) =
        persona.evidence.as_mut()
    else {
        return Err(VpProtoError::MissingField);
    };
    *proof_package = Default::default();
    assert_eq!(
        proto_to_presentation(&proto),
        Err(VpProtoError::MissingField)
    );
    Ok(())
}

#[test]
fn incomplete_legacy_credential_wire_shape_is_rejected() {
    // Preserving field numbers must not make a missing credential or proof valid.
    let old_wire = [0x0a, 0x02, 0x0a, 0x00];
    assert!(decode_presentation_proto(&old_wire).is_err());
}

#[test]
fn invalid_hash_length_is_rejected() -> Result<(), VpProtoError> {
    let mut proto =
        reallyme_ssi_proto_codec::presentation::presentation_to_proto(&sd_jwt_presentation())?;
    if let Some(
        reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation::Kind::SdJwtVc(model),
    ) = proto.kind.as_mut()
    {
        model.envelope_hash = Some(vec![1, 2, 3].into());
    } else {
        return Err(VpProtoError::MissingField);
    }

    let error = match proto_to_presentation(&proto) {
        Ok(_) => return Err(VpProtoError::InvalidBytesLen),
        Err(error) => error,
    };

    assert_eq!(error, VpProtoError::InvalidBytesLen);
    Ok(())
}

#[test]
fn missing_suite_or_invalid_artifact_digest_fails_closed() -> Result<(), VpProtoError> {
    let mut proto =
        reallyme_ssi_proto_codec::presentation::presentation_to_proto(&zk_presentation())?;
    let Some(
        reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation::Kind::Zk(model),
    ) = proto.kind.as_mut()
    else {
        return Err(VpProtoError::MissingField);
    };
    let Some(proof) = model.zk_proof.as_option_mut() else {
        return Err(VpProtoError::MissingField);
    };
    proof.proof_suite = Default::default();
    assert_eq!(
        proto_to_presentation(&proto),
        Err(VpProtoError::InvalidEnumValue)
    );

    let mut proto =
        reallyme_ssi_proto_codec::presentation::presentation_to_proto(&zk_presentation())?;
    let Some(
        reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation::Kind::Zk(model),
    ) = proto.kind.as_mut()
    else {
        return Err(VpProtoError::MissingField);
    };
    let Some(proof) = model.zk_proof.as_option_mut() else {
        return Err(VpProtoError::MissingField);
    };
    proof.artifact_manifest_sha256 = vec![1_u8; 31].into();
    assert_eq!(
        proto_to_presentation(&proto),
        Err(VpProtoError::InvalidBytesLen)
    );
    Ok(())
}

#[test]
fn oversized_proto_is_rejected_before_decode() {
    let oversized = vec![0_u8; MAX_PRESENTATION_PROTO_MESSAGE_BYTES + 1];

    let result = decode_proto(&oversized);

    assert_eq!(result, Err(VpProtoError::MessageTooLarge));
}

#[test]
fn oversized_mdoc_is_rejected_before_encode_clone() {
    let presentation = Presentation::Mdoc(Box::new(MdocPresentation {
        device_response: vec![0_u8; MAX_MDOC_DEVICE_RESPONSE_BYTES + 1],
        envelope_hash: None,
        doc_type: None,
    }));

    let result = encode_presentation_proto(&presentation);

    assert_eq!(result, Err(VpProtoError::MdocDeviceResponseTooLarge));
}

#[test]
fn oversized_generated_mdoc_is_rejected_at_model_conversion() {
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation;
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::{
        MdocPresentation as ProtoMdocPresentation, Presentation as ProtoPresentation,
    };

    let proto = ProtoPresentation::default().with_kind(presentation::Kind::Mdoc(Box::new(
        ProtoMdocPresentation {
            device_response: vec![0_u8; MAX_MDOC_DEVICE_RESPONSE_BYTES + 1].into(),
            envelope_hash: None,
            doc_type: None,
        },
    )));

    assert_eq!(
        proto_to_presentation(&proto),
        Err(VpProtoError::MdocDeviceResponseTooLarge)
    );
    assert_eq!(
        encode_proto(&proto),
        Err(VpProtoError::MdocDeviceResponseTooLarge)
    );
}

#[test]
fn oversized_proto_json_is_rejected_before_deserialization() {
    let oversized = " ".repeat(MAX_PRESENTATION_PROTO_JSON_BYTES + 1);

    let result = json_to_proto(&oversized);

    assert_eq!(result, Err(VpProtoError::JsonTooLarge));
}

#[test]
fn unknown_proto_fields_fail_closed() {
    // Field 99 is not present in Presentation. Rejecting it prevents silent
    // contract drift because the exact v1 contract has no legacy mode.
    let unknown_field = [0x98_u8, 0x06, 0x01];

    let result = decode_proto(&unknown_field);

    assert_eq!(result, Err(VpProtoError::Decode));
}

#[test]
fn decoded_proto_has_a_non_cloneable_zeroizing_owner() -> Result<(), VpProtoError> {
    assert_zeroize_on_drop::<reallyme_ssi_proto_codec::presentation::SensitivePresentationProto>();

    let encoded = encode_presentation_proto(&sd_jwt_presentation())?;
    let mut decoded = decode_proto(&encoded)?;
    decoded.zeroize();

    assert!(decoded.is_cleared());
    Ok(())
}

fn zk_proto_with<F>(mutate: F) -> Result<Vec<u8>, VpProtoError>
where
    F: FnOnce(
        &mut reallyme_ssi_proto::generated::proto::identity::presentation::v1::ZkPresentation,
    ) -> Result<(), VpProtoError>,
{
    let mut proto =
        reallyme_ssi_proto_codec::presentation::presentation_to_proto(&zk_presentation())?;
    let Some(
        reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::presentation::Kind::Zk(model),
    ) = proto.kind.as_mut()
    else {
        return Err(VpProtoError::MissingField);
    };
    mutate(model)?;
    Ok(encode_proto(&proto)?.to_vec())
}

#[test]
fn disclosure_mode_must_match_value_variant() -> Result<(), VpProtoError> {
    use buffa::EnumValue;
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::claim_disclosure;
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::DisclosureMode as PbMode;

    let cases: [(PbMode, Option<claim_disclosure::Value>); 5] = [
        (PbMode::Reveal, Some(claim_disclosure::Value::Threshold(18))),
        (
            PbMode::Gte,
            Some(claim_disclosure::Value::RevealedValue(vec![1].into())),
        ),
        (PbMode::Gte, None),
        (PbMode::Hidden, Some(claim_disclosure::Value::Threshold(18))),
        (
            PbMode::MemberOfSet,
            Some(claim_disclosure::Value::Threshold(18)),
        ),
    ];
    for (mode, value) in cases {
        let encoded = zk_proto_with(|model| {
            let disclosure = model
                .disclosures
                .get_mut(0)
                .ok_or(VpProtoError::MissingField)?;
            disclosure.mode = EnumValue::from(mode);
            disclosure.value = value;
            Ok(())
        })?;
        assert_eq!(
            decode_presentation_proto(&encoded),
            Err(VpProtoError::InconsistentDisclosure)
        );
    }
    Ok(())
}

#[test]
fn inverted_disclosure_range_is_rejected() -> Result<(), VpProtoError> {
    use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::claim_disclosure;

    let encoded = zk_proto_with(|model| {
        let disclosure = model
            .disclosures
            .get_mut(2)
            .ok_or(VpProtoError::MissingField)?;
        let Some(claim_disclosure::Value::Range(range)) = disclosure.value.as_mut() else {
            return Err(VpProtoError::MissingField);
        };
        range.min = 300;
        range.max = 200;
        Ok(())
    })?;

    assert_eq!(
        decode_presentation_proto(&encoded),
        Err(VpProtoError::InconsistentDisclosure)
    );
    Ok(())
}

#[test]
fn unspecified_disclosure_mode_is_rejected() -> Result<(), VpProtoError> {
    let encoded = zk_proto_with(|model| {
        let disclosure = model
            .disclosures
            .get_mut(0)
            .ok_or(VpProtoError::MissingField)?;
        disclosure.mode = Default::default();
        Ok(())
    })?;

    assert_eq!(
        decode_presentation_proto(&encoded),
        Err(VpProtoError::InvalidEnumValue)
    );
    Ok(())
}

#[test]
fn unspecified_status_purpose_is_rejected() -> Result<(), VpProtoError> {
    let encoded = zk_proto_with(|model| {
        let status = model
            .credential
            .as_option_mut()
            .and_then(|credential| credential.status.as_option_mut())
            .ok_or(VpProtoError::MissingField)?;
        status.purpose = Default::default();
        Ok(())
    })?;

    assert_eq!(
        decode_presentation_proto(&encoded),
        Err(VpProtoError::InvalidEnumValue)
    );
    Ok(())
}

#[test]
fn inconsistent_disclosure_model_is_rejected_before_encoding() {
    let mut presentation = zk_presentation();
    let Presentation::Zk(model) = &mut presentation else {
        return;
    };
    let ZkPresentation::Credential(model) = model.as_mut() else {
        panic!("the test constructs a credential presentation");
    };
    if let Some(disclosure) = model.disclosures.get_mut(0) {
        disclosure.revealed_value = Some(vec![1]);
    }

    assert_eq!(
        encode_presentation_proto(&presentation),
        Err(VpProtoError::InconsistentDisclosure)
    );
    assert_eq!(
        presentation_to_proto_json(&presentation),
        Err(VpProtoError::InconsistentDisclosure)
    );
    assert_eq!(
        presentation_to_proto(&presentation),
        Err(VpProtoError::InconsistentDisclosure)
    );
}

#[test]
fn proto_json_rejects_duplicate_members_and_accepts_original_names_and_null() {
    let duplicate = r#"{"mdoc":{"deviceResponse":"AQ=="},"mdoc":{"deviceResponse":"Ag=="}}"#;
    assert!(matches!(
        json_to_proto(duplicate),
        Err(VpProtoError::JsonDeserialize)
    ));

    let Ok(json) = presentation_to_proto_json(&zk_presentation()) else {
        panic!("valid ZK presentation must serialize as ProtoJSON");
    };
    let original_name = json.replace("\"zkProof\"", "\"zk_proof\"");
    assert!(json_to_proto(&original_name).is_ok());

    let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&json) else {
        panic!("generated ProtoJSON must parse");
    };
    let Some(zk) = parsed
        .get_mut("zk")
        .and_then(serde_json::Value::as_object_mut)
    else {
        panic!("generated ZK ProtoJSON must contain a ZK object");
    };
    zk.insert("qeaa".to_owned(), serde_json::Value::Null);
    let Ok(with_null_qeaa) = serde_json::to_string(&parsed) else {
        panic!("ProtoJSON with a null QEAA value must serialize");
    };
    assert!(json_to_proto(&with_null_qeaa).is_ok());
}

#[test]
fn unspecified_status_purpose_model_is_rejected_before_encoding() {
    let mut presentation = zk_presentation();
    let Presentation::Zk(model) = &mut presentation else {
        return;
    };
    let ZkPresentation::Credential(model) = model.as_mut() else {
        panic!("the test constructs a credential presentation");
    };
    model.credential.status.purpose = StatusPurpose::Unspecified;

    assert_eq!(
        encode_presentation_proto(&presentation),
        Err(VpProtoError::InvalidEnumValue)
    );
}

#[test]
fn mdoc_presentation_round_trips_through_owned_decode() -> Result<(), VpProtoError> {
    let presentation = Presentation::Mdoc(Box::new(MdocPresentation {
        device_response: vec![0xA1, 0x01, 0x02],
        envelope_hash: Some([5_u8; 32]),
        doc_type: Some("eu.europa.ec.eudi.pid.1".to_owned()),
    }));

    let encoded = encode_presentation_proto(&presentation)?;
    assert_eq!(decode_presentation_proto(&encoded)?, presentation);
    Ok(())
}

#[test]
fn presentation_protojson_matches_existing_wire_bytes() -> Result<(), VpProtoError> {
    for (presentation, expected) in [
        (
            sd_jwt_presentation(),
            r#"{"sdJwtVc":{"sdJwt":"header.payload.signature","disclosures":["disclosure-1","disclosure-2"],"kbJwt":"kb.header.payload.signature","vct":"eu.pid.v1","envelopeHash":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}}"#,
        ),
        (
            zk_presentation(),
            r#"{"zk":{"freshness":{"challenge":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","audienceHash":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","expiryUnix":"1700000000"},"credential":{"envelopeHash":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","issuerDid":"did:me:test","status":{"statusListUrl":"https://issuer.example/status/1","statusListId":"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=","statusListIndex":"42","purpose":"STATUS_PURPOSE_REVOCATION"}},"disclosures":[{"claimPath":"/age","mode":"DISCLOSURE_MODE_GTE","threshold":"18"},{"claimPath":"/country","mode":"DISCLOSURE_MODE_MEMBER_OF_SET","set":{"values":["TVQ=","REU="]}},{"claimPath":"/income","mode":"DISCLOSURE_MODE_RANGE","range":{"min":"100","max":"200"}}],"zkProof":{"circuitId":"pid-age","circuitVersion":"1","vkId":"vk-1","proofBytes":"CQgH","publicInputs":{"age_over_18":"AQ=="},"proofSuite":"ZK_PROOF_SUITE_BARRETENBERG_ULTRAHONK_KECCAK_ZK_NO_IPA","artifactManifestSha256":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="},"qeaa":{"required":true,"auditReportHash":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","maxStatusAgeSeconds":3600}}}"#,
        ),
    ] {
        assert_eq!(&*presentation_to_proto_json(&presentation)?, expected);
        assert_eq!(proto_json_to_presentation(expected)?, presentation);
    }
    Ok(())
}

#[test]
fn presentation_protojson_rejects_unknown_nested_fields_and_mixed_profiles() {
    for invalid in [
        r#"{"zk":{"freshness":{"unrecognized":true}}}"#,
        r#"{"mdoc":{"deviceResponse":"Cg==","unrecognized":true}}"#,
        r#"{"zk":{"persona":{},"disclosures":[]}}"#,
        r#"{"zk":{"common_root":{},"qeaa":null}}"#,
        r#"{"zk":{"zkProof":{"publicInputs":{"sample":"AQ==","sample":"Ag=="}}}}"#,
    ] {
        assert!(matches!(
            json_to_proto(invalid),
            Err(VpProtoError::JsonDeserialize)
        ));
    }
}

#[test]
fn presentation_protojson_enforces_legacy_object_and_array_shapes() {
    for invalid in [
        r#"{"mdoc":["AQ==",null,"doc"]}"#,
        r#"{"sdJwtVc":["header.payload.signature",["disclosure"],null,null,null]}"#,
        r#"{"zk":{"freshness":null}}"#,
        r#"{"zk":{"credential":{"status":null}}}"#,
        r#"{"zk":{"disclosures":null}}"#,
        r#"{"zk":{"disclosures":[{"range":null}]}}"#,
        r#"{"zk":{"disclosures":[{"set":null}]}}"#,
        r#"{"zk":{"zkProof":{"publicInputs":null}}}"#,
        r#"{"zk":{"persona":{"prepared":null}}}"#,
        r#"{"zk":{"common_root":{"freshness":[]}}}"#,
    ] {
        assert!(matches!(
            json_to_proto(invalid),
            Err(VpProtoError::JsonDeserialize)
        ));
    }
    assert!(matches!(
        proto_json_to_presentation(r#"{"mdoc":["AQ=="]}"#),
        Err(VpProtoError::JsonDeserialize)
    ));
}

#[test]
fn zk_public_inputs_have_stable_json_and_binary_order() -> Result<(), VpProtoError> {
    let mut input = zk_presentation();
    let Presentation::Zk(zk) = &mut input else {
        return Err(VpProtoError::MissingField);
    };
    let ZkPresentation::Credential(credential) = zk.as_mut() else {
        return Err(VpProtoError::MissingField);
    };
    credential
        .zk_proof
        .public_inputs
        .insert("z-last".to_owned(), vec![3]);
    credential
        .zk_proof
        .public_inputs
        .insert("A-first".to_owned(), vec![2]);

    let json = presentation_to_proto_json(&input)?;
    assert!(
        json.contains(r#""publicInputs":{"A-first":"Ag==","age_over_18":"AQ==","z-last":"Aw=="}"#)
    );
    let binary = encode_presentation_proto(&input)?;
    for _ in 0..16 {
        assert_eq!(*presentation_to_proto_json(&input)?, *json);
        assert_eq!(*encode_presentation_proto(&input)?, *binary);
    }
    assert_eq!(proto_json_to_presentation(&json)?, input);
    assert_eq!(decode_presentation_proto(&binary)?, input);
    Ok(())
}
