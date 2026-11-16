// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use buffa::{EnumValue, Enumeration, MessageField};
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;
use reallyme_ssi_proto::generated::proto::identity::presentation::v1 as pb;
use reallyme_ssi_proto::generated::proto::identity::presentation::v1::__buffa::oneof::{
    claim_disclosure, presentation,
};
use reallyme_vp_core as vp;

use crate::presentation::{VpProtoError, MAX_MDOC_DEVICE_RESPONSE_BYTES};

#[path = "validate_disclosure.rs"]
mod validate_disclosure;
#[path = "mapping_zk.rs"]
mod zk;

use validate_disclosure::{validate_disclosure_model, validate_disclosure_value};
use zk::{zk_from_proto, zk_to_proto};

/// Convert the Rust VP model to the generated protobuf model.
///
/// Generated fields retain wiping ownership through encoding and on drop.
pub fn presentation_to_proto(
    presentation_model: &vp::Presentation,
) -> Result<pb::Presentation, VpProtoError> {
    validate_presentation_semantics(presentation_model)?;
    match presentation_model {
        vp::Presentation::Zk(presentation_model) => Ok(pb::Presentation {
            kind: Some(presentation::Kind::Zk(Box::new(zk_to_proto(
                presentation_model,
            )?))),
        }),
        vp::Presentation::SdJwtVc(presentation_model) => Ok(pb::Presentation {
            kind: Some(presentation::Kind::SdJwtVc(Box::new(sd_jwt_to_proto(
                presentation_model,
            )))),
        }),
        vp::Presentation::Mdoc(presentation_model) => Ok(pb::Presentation {
            kind: Some(presentation::Kind::Mdoc(Box::new(mdoc_to_proto(
                presentation_model,
            )))),
        }),
        _ => Err(VpProtoError::InvalidEnumValue),
    }
}

/// Convert a generated protobuf model to the Rust VP model.
///
/// The input remains owned by the caller and may contain sensitive bytes after
/// this conversion. Use [`super::decode_proto`] for an owned, zeroizing decode.
pub fn proto_to_presentation(
    presentation_model: &pb::Presentation,
) -> Result<vp::Presentation, VpProtoError> {
    match presentation_model
        .kind
        .as_ref()
        .ok_or(VpProtoError::MissingField)?
    {
        presentation::Kind::Zk(model) => Ok(vp::Presentation::Zk(Box::new(zk_from_proto(model)?))),
        presentation::Kind::SdJwtVc(model) => Ok(vp::Presentation::SdJwtVc(Box::new(
            sd_jwt_from_proto(model)?,
        ))),
        presentation::Kind::Mdoc(model) => {
            Ok(vp::Presentation::Mdoc(Box::new(mdoc_from_proto(model)?)))
        }
    }
}

/// Convert a generated protobuf model to the Rust VP model, moving large
/// owned fields out of `presentation_model` instead of copying them.
///
/// Fields are only moved after every fallible check for the selected variant
/// has passed, so an error never leaves moved plaintext outside a zeroizing
/// owner. Remaining material stays in `presentation_model` for its owner to
/// zeroize.
pub(crate) fn take_proto_into_presentation(
    presentation_model: &mut pb::Presentation,
) -> Result<vp::Presentation, VpProtoError> {
    match presentation_model
        .kind
        .as_mut()
        .ok_or(VpProtoError::MissingField)?
    {
        presentation::Kind::Zk(model) => Ok(vp::Presentation::Zk(Box::new(zk_from_proto(model)?))),
        presentation::Kind::SdJwtVc(model) => Ok(vp::Presentation::SdJwtVc(Box::new(
            sd_jwt_from_proto(model)?,
        ))),
        presentation::Kind::Mdoc(model) => Ok(vp::Presentation::Mdoc(Box::new(
            mdoc_take_from_proto(model)?,
        ))),
    }
}

/// Validate cross-field semantics of a Rust VP model before encoding.
///
/// `presentation_to_proto` maps the first populated disclosure value, so an
/// inconsistent model must be rejected before it reaches the wire.
pub(crate) fn validate_presentation_semantics(
    presentation_model: &vp::Presentation,
) -> Result<(), VpProtoError> {
    let vp::Presentation::Zk(model) = presentation_model else {
        return Ok(());
    };
    match model.as_ref() {
        vp::ZkPresentation::Credential(value) => {
            if matches!(
                value.credential.status.purpose,
                vp::StatusPurpose::Unspecified
            ) {
                return Err(VpProtoError::InvalidEnumValue);
            }
        }
        vp::ZkPresentation::Persona(value) => match &value.evidence {
            vp::ZkPersonaEvidence::RequestBound { proof_package } if proof_package.is_empty() => {
                return Err(VpProtoError::MissingField);
            }
            vp::ZkPersonaEvidence::Prepared(prepared)
                if prepared.prepared_evidence_package.is_empty()
                    || prepared.current_state_package.is_empty()
                    || prepared.verifier_request.is_empty()
                    || prepared.holder_authentication.is_empty() =>
            {
                return Err(VpProtoError::MissingField);
            }
            _ => {}
        },
        vp::ZkPresentation::CommonRoot(value) if value.proof_package.is_empty() => {
            return Err(VpProtoError::MissingField);
        }
        _ => {}
    }
    for disclosure in model.disclosures() {
        validate_disclosure_model(disclosure)?;
    }
    Ok(())
}

fn mdoc_to_proto(model: &vp::MdocPresentation) -> pb::MdocPresentation {
    pb::MdocPresentation {
        device_response: model.device_response.clone().into(),
        envelope_hash: model.envelope_hash.map(|hash| Vec::from(hash).into()),
        doc_type: model.doc_type.clone().map(Into::into),
    }
}

fn mdoc_from_proto(model: &pb::MdocPresentation) -> Result<vp::MdocPresentation, VpProtoError> {
    if model.device_response.len() > MAX_MDOC_DEVICE_RESPONSE_BYTES {
        return Err(VpProtoError::MdocDeviceResponseTooLarge);
    }
    let envelope_hash = optional_slice_to_32(model.envelope_hash.as_deref())?;
    Ok(vp::MdocPresentation {
        device_response: model.device_response.to_vec(),
        envelope_hash,
        doc_type: model.doc_type.as_deref().map(str::to_owned),
    })
}

fn mdoc_take_from_proto(
    model: &mut pb::MdocPresentation,
) -> Result<vp::MdocPresentation, VpProtoError> {
    if model.device_response.len() > MAX_MDOC_DEVICE_RESPONSE_BYTES {
        return Err(VpProtoError::MdocDeviceResponseTooLarge);
    }
    let envelope_hash = optional_slice_to_32(model.envelope_hash.as_deref())?;
    let mut response = core::mem::take(&mut model.device_response).into_zeroizing();
    Ok(vp::MdocPresentation {
        device_response: core::mem::take(&mut *response),
        envelope_hash,
        doc_type: model.doc_type.as_deref().map(str::to_owned),
    })
}

fn sd_jwt_to_proto(model: &vp::SdJwtVcPresentation) -> pb::SdJwtVcPresentation {
    pb::SdJwtVcPresentation {
        sd_jwt: model.sd_jwt.clone().into(),
        disclosures: model
            .disclosures
            .iter()
            .map(|value| value.clone().into())
            .collect(),
        kb_jwt: model.kb_jwt.clone().map(Into::into),
        vct: model.vct.clone().map(Into::into),
        envelope_hash: model.envelope_hash.map(|hash| Vec::from(hash).into()),
    }
}

fn sd_jwt_from_proto(
    model: &pb::SdJwtVcPresentation,
) -> Result<vp::SdJwtVcPresentation, VpProtoError> {
    let envelope_hash = optional_slice_to_32(model.envelope_hash.as_deref())?;
    Ok(vp::SdJwtVcPresentation {
        sd_jwt: model.sd_jwt.as_ref().to_owned(),
        disclosures: model
            .disclosures
            .iter()
            .map(|value| value.as_ref().to_owned())
            .collect(),
        kb_jwt: model.kb_jwt.as_deref().map(str::to_owned),
        vct: model.vct.as_deref().map(str::to_owned),
        envelope_hash,
    })
}

fn freshness_to_proto(model: &vp::PresentationFreshness) -> pb::PresentationFreshness {
    pb::PresentationFreshness {
        challenge: Vec::from(model.challenge).into(),
        audience_hash: Vec::from(model.audience_hash).into(),
        expiry_unix: model.expiry_unix,
    }
}

fn freshness_from_proto(
    model: &pb::PresentationFreshness,
) -> Result<vp::PresentationFreshness, VpProtoError> {
    Ok(vp::PresentationFreshness {
        challenge: slice_to_32(&model.challenge)?,
        audience_hash: slice_to_32(&model.audience_hash)?,
        expiry_unix: model.expiry_unix,
    })
}

fn credential_to_proto(
    model: &vp::CredentialReference,
) -> Result<pb::CredentialReference, VpProtoError> {
    Ok(pb::CredentialReference {
        envelope_hash: Vec::from(model.envelope_hash).into(),
        issuer_did: model.issuer_did.clone().into(),
        status: MessageField::some(status_to_proto(&model.status)?),
    })
}

fn credential_from_proto(
    model: &pb::CredentialReference,
) -> Result<vp::CredentialReference, VpProtoError> {
    let status = status_from_proto(model.status.as_option().ok_or(VpProtoError::MissingField)?)?;
    Ok(vp::CredentialReference {
        envelope_hash: slice_to_32(&model.envelope_hash)?,
        issuer_did: model.issuer_did.as_ref().to_owned(),
        status,
    })
}

fn status_to_proto(
    model: &vp::CredentialStatusRef,
) -> Result<pb::CredentialStatusRef, VpProtoError> {
    Ok(pb::CredentialStatusRef {
        status_list_url: model.status_list_url.clone().into(),
        status_list_id: Vec::from(model.status_list_id).into(),
        status_list_index: model.status_list_index,
        purpose: EnumValue::from(status_purpose_to_proto(model.purpose)?),
    })
}

fn status_from_proto(
    model: &pb::CredentialStatusRef,
) -> Result<vp::CredentialStatusRef, VpProtoError> {
    let status_list_id = slice_to_32(&model.status_list_id)?;
    let purpose = status_purpose_from_proto(model.purpose.to_i32())?;
    Ok(vp::CredentialStatusRef {
        status_list_url: model.status_list_url.as_ref().to_owned(),
        status_list_id,
        status_list_index: model.status_list_index,
        purpose,
    })
}

fn disclosure_to_proto(model: &vp::ClaimDisclosure) -> Result<pb::ClaimDisclosure, VpProtoError> {
    Ok(pb::ClaimDisclosure {
        claim_path: model.claim_path.clone().into(),
        mode: EnumValue::from(disclosure_mode_to_proto(model.mode)?),
        value: disclosure_value_to_proto(model),
    })
}

fn disclosure_from_proto(model: &pb::ClaimDisclosure) -> Result<vp::ClaimDisclosure, VpProtoError> {
    let mode = disclosure_mode_from_proto(model.mode.to_i32())?;
    validate_disclosure_value(mode, model.value.as_ref())?;

    let mut disclosure = vp::ClaimDisclosure {
        claim_path: model.claim_path.as_ref().to_owned(),
        mode,
        revealed_value: None,
        threshold: None,
        range: None,
        set: None,
    };

    match model.value.as_ref() {
        Some(claim_disclosure::Value::RevealedValue(value)) => {
            disclosure.revealed_value = Some(value.to_vec());
        }
        Some(claim_disclosure::Value::Threshold(value)) => {
            disclosure.threshold = Some(*value);
        }
        Some(claim_disclosure::Value::Range(value)) => {
            disclosure.range = Some(vp::Range {
                min: value.min,
                max: value.max,
            });
        }
        Some(claim_disclosure::Value::Set(value)) => {
            disclosure.set = Some(vp::ValueSet {
                values: value.values.iter().map(|item| item.to_vec()).collect(),
            });
        }
        None => {}
    }

    Ok(disclosure)
}

fn disclosure_value_to_proto(model: &vp::ClaimDisclosure) -> Option<claim_disclosure::Value> {
    if let Some(value) = &model.revealed_value {
        return Some(claim_disclosure::Value::RevealedValue(value.clone().into()));
    }

    if let Some(value) = model.threshold {
        return Some(claim_disclosure::Value::Threshold(value));
    }

    if let Some(value) = &model.range {
        return Some(claim_disclosure::Value::Range(Box::new(pb::Range {
            min: value.min,
            max: value.max,
        })));
    }

    model.set.as_ref().map(|value| {
        claim_disclosure::Value::Set(Box::new(pb::ValueSet {
            values: value
                .values
                .iter()
                .map(|item| item.clone().into())
                .collect(),
        }))
    })
}

fn zk_proof_to_proto(model: &vp::ZkProof) -> Result<pb::ZkProof, VpProtoError> {
    Ok(pb::ZkProof {
        circuit_id: model.circuit_id.clone().into(),
        circuit_version: model.circuit_version.clone().into(),
        vk_id: model.vk_id.clone().into(),
        proof_bytes: model.proof_bytes.clone().into(),
        public_inputs: model
            .public_inputs
            .iter()
            .map(|(name, value)| (name.clone().into(), value.clone().into()))
            .collect(),
        proof_suite: EnumValue::from(match model.proof_suite {
            vp::ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa => {
                pb::ZkProofSuite::BarretenbergUltrahonkKeccakZkNoIpa
            }
            _ => return Err(VpProtoError::InvalidEnumValue),
        }),
        artifact_manifest_sha256: model.artifact_manifest_sha256.to_vec().into(),
    })
}

fn zk_proof_from_proto(model: &pb::ZkProof) -> Result<vp::ZkProof, VpProtoError> {
    let proof_suite = match pb::ZkProofSuite::from_i32(model.proof_suite.to_i32()) {
        Some(pb::ZkProofSuite::BarretenbergUltrahonkKeccakZkNoIpa) => {
            vp::ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa
        }
        Some(pb::ZkProofSuite::Unspecified) | None => {
            return Err(VpProtoError::InvalidEnumValue);
        }
    };
    let artifact_manifest_sha256 = slice_to_32(&model.artifact_manifest_sha256)?;
    Ok(vp::ZkProof {
        circuit_id: model.circuit_id.as_ref().to_owned(),
        circuit_version: model.circuit_version.as_ref().to_owned(),
        vk_id: model.vk_id.as_ref().to_owned(),
        proof_bytes: model.proof_bytes.to_vec(),
        public_inputs: model
            .public_inputs
            .iter()
            .map(|(name, value)| (name.as_ref().to_owned(), value.to_vec()))
            .collect::<BTreeMap<_, _>>(),
        proof_suite,
        artifact_manifest_sha256,
    })
}

fn qeaa_to_proto(model: &vp::QeaaVerifierHints) -> pb::QeaaVerifierHints {
    pb::QeaaVerifierHints {
        required: model.required,
        audit_report_hash: model.audit_report_hash.map(|hash| Vec::from(hash).into()),
        max_status_age_seconds: model.max_status_age_seconds,
    }
}

fn qeaa_from_proto(model: &pb::QeaaVerifierHints) -> Result<vp::QeaaVerifierHints, VpProtoError> {
    Ok(vp::QeaaVerifierHints {
        required: model.required,
        audit_report_hash: optional_slice_to_32(model.audit_report_hash.as_deref())?,
        max_status_age_seconds: model.max_status_age_seconds,
    })
}

fn status_purpose_to_proto(
    purpose: vp::StatusPurpose,
) -> Result<credential_pb::StatusPurpose, VpProtoError> {
    match purpose {
        vp::StatusPurpose::Unspecified => Ok(credential_pb::StatusPurpose::Unspecified),
        vp::StatusPurpose::Revocation => Ok(credential_pb::StatusPurpose::Revocation),
        vp::StatusPurpose::Suspension => Ok(credential_pb::StatusPurpose::Suspension),
        _ => Err(VpProtoError::InvalidEnumValue),
    }
}

fn status_purpose_from_proto(value: i32) -> Result<vp::StatusPurpose, VpProtoError> {
    match credential_pb::StatusPurpose::from_i32(value).ok_or(VpProtoError::InvalidEnumValue)? {
        credential_pb::StatusPurpose::STATUS_PURPOSE_UNSPECIFIED => {
            Err(VpProtoError::InvalidEnumValue)
        }
        credential_pb::StatusPurpose::STATUS_PURPOSE_REVOCATION => {
            Ok(vp::StatusPurpose::Revocation)
        }
        credential_pb::StatusPurpose::STATUS_PURPOSE_SUSPENSION => {
            Ok(vp::StatusPurpose::Suspension)
        }
    }
}

fn disclosure_mode_to_proto(mode: vp::DisclosureMode) -> Result<pb::DisclosureMode, VpProtoError> {
    match mode {
        vp::DisclosureMode::Unspecified => Ok(pb::DisclosureMode::Unspecified),
        vp::DisclosureMode::Hidden => Ok(pb::DisclosureMode::Hidden),
        vp::DisclosureMode::Reveal => Ok(pb::DisclosureMode::Reveal),
        vp::DisclosureMode::Eq => Ok(pb::DisclosureMode::Eq),
        vp::DisclosureMode::Gte => Ok(pb::DisclosureMode::Gte),
        vp::DisclosureMode::Lte => Ok(pb::DisclosureMode::Lte),
        vp::DisclosureMode::Range => Ok(pb::DisclosureMode::Range),
        vp::DisclosureMode::MemberOfSet => Ok(pb::DisclosureMode::MemberOfSet),
        _ => Err(VpProtoError::InvalidEnumValue),
    }
}

fn disclosure_mode_from_proto(value: i32) -> Result<vp::DisclosureMode, VpProtoError> {
    match pb::DisclosureMode::from_i32(value).ok_or(VpProtoError::InvalidEnumValue)? {
        pb::DisclosureMode::DISCLOSURE_MODE_UNSPECIFIED => Err(VpProtoError::InvalidEnumValue),
        pb::DisclosureMode::DISCLOSURE_MODE_HIDDEN => Ok(vp::DisclosureMode::Hidden),
        pb::DisclosureMode::DISCLOSURE_MODE_REVEAL => Ok(vp::DisclosureMode::Reveal),
        pb::DisclosureMode::DISCLOSURE_MODE_EQ => Ok(vp::DisclosureMode::Eq),
        pb::DisclosureMode::DISCLOSURE_MODE_GTE => Ok(vp::DisclosureMode::Gte),
        pb::DisclosureMode::DISCLOSURE_MODE_LTE => Ok(vp::DisclosureMode::Lte),
        pb::DisclosureMode::DISCLOSURE_MODE_RANGE => Ok(vp::DisclosureMode::Range),
        pb::DisclosureMode::DISCLOSURE_MODE_MEMBER_OF_SET => Ok(vp::DisclosureMode::MemberOfSet),
    }
}

fn optional_slice_to_32(value: Option<&[u8]>) -> Result<Option<[u8; 32]>, VpProtoError> {
    value.map(slice_to_32).transpose()
}

/// Copy a fixed-width field without allocating an intermediate heap buffer
/// that would otherwise be released without zeroization.
fn slice_to_32(value: &[u8]) -> Result<[u8; 32], VpProtoError> {
    <[u8; 32]>::try_from(value).map_err(|_| VpProtoError::InvalidBytesLen)
}
