// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    validate_claims_commitment, validate_public_key_ref, validate_registry,
    validate_subject_private_bundle, ClaimDefinition, ClaimDisclosurePolicy, ClaimOpening,
    ClaimType, ClaimsCommitment, ClaimsError, ClaimsInvalidReason, ClaimsRegistry,
    CommitmentLimits, CredentialAlgorithm, DisclosureMode, DomainTags, KeyAssurance, KeyReference,
    MerkleTreeInfo, PublicKeyRef, PublicKeyRepresentation, RawPublicKeySerialization, Signature,
    SubjectPrivateBundle,
};
use buffa::{EnumValue, Enumeration, MessageField};
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as pb;
use std::collections::BTreeMap;

/// Convert a native claims registry into the generated protobuf boundary.
pub fn registry_to_proto(registry: &ClaimsRegistry) -> Result<pb::ClaimsRegistry, ClaimsError> {
    validate_registry(registry)?;
    let mut out = pb::ClaimsRegistry {
        claimset_id: registry.claimset_id.clone(),
        ..pb::ClaimsRegistry::default()
    };
    for (key, value) in &registry.claims {
        out.claims
            .insert(key.clone(), claim_definition_to_proto(value));
    }
    Ok(out)
}

/// Convert a generated claims registry into the native semantic model.
pub fn registry_from_proto(registry: &pb::ClaimsRegistry) -> Result<ClaimsRegistry, ClaimsError> {
    let mut claims = BTreeMap::new();
    for (key, value) in &registry.claims {
        claims.insert(key.clone(), claim_definition_from_proto(value)?);
    }
    let out = ClaimsRegistry {
        claimset_id: registry.claimset_id.clone(),
        claims,
    };
    validate_registry(&out)?;
    Ok(out)
}

/// Convert a native claim definition into the generated protobuf boundary.
pub fn claim_definition_to_proto(definition: &ClaimDefinition) -> pb::ClaimDefinition {
    pb::ClaimDefinition {
        claim_id: definition.claim_id.clone(),
        r#type: EnumValue::from(claim_type_to_proto(definition.claim_type)),
        encoding: definition.encoding.clone(),
        disclosure: MessageField::some(disclosure_policy_to_proto(&definition.disclosure)),
        ..pb::ClaimDefinition::default()
    }
}

/// Convert a generated claim definition into the native semantic model.
pub fn claim_definition_from_proto(
    definition: &pb::ClaimDefinition,
) -> Result<ClaimDefinition, ClaimsError> {
    let disclosure = definition
        .disclosure
        .as_option()
        .ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidDisclosureMode,
        ))?;
    Ok(ClaimDefinition {
        claim_id: definition.claim_id.clone(),
        claim_type: claim_type_from_proto(definition.r#type.to_i32())?,
        encoding: definition.encoding.clone(),
        disclosure: disclosure_policy_from_proto(disclosure)?,
    })
}

/// Convert a native disclosure policy into the generated protobuf boundary.
pub fn disclosure_policy_to_proto(policy: &ClaimDisclosurePolicy) -> pb::ClaimDisclosurePolicy {
    pb::ClaimDisclosurePolicy {
        allow_reveal: policy.allow_reveal,
        predicates: policy
            .predicates
            .iter()
            .copied()
            .map(disclosure_mode_to_proto)
            .map(EnumValue::from)
            .collect(),
        ..pb::ClaimDisclosurePolicy::default()
    }
}

/// Convert a generated disclosure policy into the native semantic model.
pub fn disclosure_policy_from_proto(
    policy: &pb::ClaimDisclosurePolicy,
) -> Result<ClaimDisclosurePolicy, ClaimsError> {
    Ok(ClaimDisclosurePolicy {
        allow_reveal: policy.allow_reveal,
        predicates: policy
            .predicates
            .iter()
            .map(|mode| disclosure_mode_from_proto(mode.to_i32()))
            .collect::<Result<Vec<_>, _>>()?,
    })
}

/// Convert a native claims commitment into the generated protobuf boundary.
pub fn claims_commitment_to_proto(
    commitment: &ClaimsCommitment,
) -> Result<pb::ClaimsCommitment, ClaimsError> {
    validate_claims_commitment(commitment)?;
    Ok(pb::ClaimsCommitment {
        merkle_root: commitment.merkle_root.clone().into(),
        claimset_id: commitment.claimset_id.clone().into(),
        hash_alg: commitment.hash_alg.clone().into(),
        value_encoding: commitment.value_encoding.clone().into(),
        domain_tags: MessageField::some(domain_tags_to_proto(&commitment.domain_tags)),
        limits: MessageField::some(commitment_limits_to_proto(commitment.limits)),

    })
}

/// Convert a generated claims commitment into the native semantic model.
pub fn claims_commitment_from_proto(
    commitment: &pb::ClaimsCommitment,
) -> Result<ClaimsCommitment, ClaimsError> {
    let domain_tags = commitment
        .domain_tags
        .as_option()
        .ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentDomainTags,
        ))?;
    let limits = commitment
        .limits
        .as_option()
        .ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ))?;
    let out = ClaimsCommitment {
        merkle_root: commitment.merkle_root.to_vec(),
        claimset_id: commitment.claimset_id.as_ref().to_owned(),
        hash_alg: commitment.hash_alg.as_ref().to_owned(),
        value_encoding: commitment.value_encoding.as_ref().to_owned(),
        domain_tags: domain_tags_from_proto(domain_tags),
        limits: commitment_limits_from_proto(limits),
    };
    validate_claims_commitment(&out)?;
    Ok(out)
}

/// Convert a holder-private bundle into the generated protobuf boundary.
pub fn subject_private_bundle_to_proto(
    commitment: &ClaimsCommitment,
    bundle: &SubjectPrivateBundle,
) -> Result<pb::SubjectPrivateBundle, ClaimsError> {
    validate_subject_private_bundle(commitment, bundle)?;
    Ok(pb::SubjectPrivateBundle {
        holder_key: bundle
            .holder_key
            .as_ref()
            .map(public_key_ref_to_proto)
            .into(),
        envelope_hash: bundle.envelope_hash.clone().into(),
        issuer_signature: MessageField::some(signature_to_proto(&bundle.issuer_signature)),
        tree: MessageField::some(merkle_tree_info_to_proto(bundle.tree)),
        claims: bundle.claims.iter().map(claim_opening_to_proto).collect(),
    })
}

/// Convert a generated holder-private bundle into the native semantic model.
pub fn subject_private_bundle_from_proto(
    commitment: &ClaimsCommitment,
    bundle: &pb::SubjectPrivateBundle,
) -> Result<SubjectPrivateBundle, ClaimsError> {
    let tree = bundle.tree.as_option().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidPrivateBundleTree,
    ))?;
    let issuer_signature = bundle
        .issuer_signature
        .as_option()
        .ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ))?;
    // Complete the fallible conversions before copying claim material into
    // the native bundle's cleanup owner.
    let holder_key = bundle
        .holder_key
        .as_option()
        .map(public_key_ref_from_proto)
        .transpose()?;
    let issuer_signature = signature_from_proto(issuer_signature)?;
    let out = SubjectPrivateBundle {
        holder_key,
        envelope_hash: bundle.envelope_hash.to_vec(),
        issuer_signature,
        tree: merkle_tree_info_from_proto(tree),
        claims: bundle.claims.iter().map(claim_opening_from_proto).collect(),
    };
    validate_subject_private_bundle(commitment, &out)?;
    Ok(out)
}

fn claim_opening_to_proto(opening: &ClaimOpening) -> pb::ClaimOpening {
    pb::ClaimOpening {
        claim_path: opening.claim_path.clone().into(),
        salt: opening.salt.clone().into(),
        value: opening.value.clone().into(),
        index: opening.index,
        merkle_path: opening.merkle_path.iter().cloned().map(Into::into).collect(),
    }
}

/// Convert a semantic public key reference into its protobuf boundary.
pub fn public_key_ref_to_proto(key: &PublicKeyRef) -> pb::PublicKeyRef {
    pb::PublicKeyRef {
        reference: MessageField::some(key_reference_to_proto(&key.reference)),
        public_key: MessageField::some(public_key_material_to_proto(key.alg, &key.public_key)),
        assurance: MessageField::some(key_assurance_to_proto(&key.assurance)),
    }
}

/// Convert and validate a protobuf public key reference.
pub fn public_key_ref_from_proto(key: &pb::PublicKeyRef) -> Result<PublicKeyRef, ClaimsError> {
    let reference = key.reference.as_option().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidCommitmentMaterial,
    ))?;
    let public_key = key.public_key.as_option().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidCommitmentMaterial,
    ))?;
    let assurance = key.assurance.as_option().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidCommitmentMaterial,
    ))?;
    let out = PublicKeyRef {
        alg: algorithm_from_proto(public_key.alg.to_i32())?,
        reference: key_reference_from_proto(reference)?,
        public_key: public_key_material_from_proto(public_key)?.1,
        assurance: key_assurance_from_proto(assurance)?,
    };
    validate_public_key_ref(&out)?;
    Ok(out)
}

fn signature_to_proto(signature: &Signature) -> pb::Signature {
    pb::Signature {
        verification_key: MessageField::some(public_key_ref_to_proto(&signature.verification_key)),
        raw_rs: signature.raw_rs.clone().into(),
    }
}

fn signature_from_proto(signature: &pb::Signature) -> Result<Signature, ClaimsError> {
    let verification_key =
        signature
            .verification_key
            .as_option()
            .ok_or(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidCommitmentMaterial,
            ))?;
    Ok(Signature {
        verification_key: public_key_ref_from_proto(verification_key)?,
        raw_rs: signature.raw_rs.to_vec(),
    })
}

/// Convert algorithm-tagged public material into protobuf.
pub fn public_key_material_to_proto(
    algorithm: CredentialAlgorithm,
    public_key: &PublicKeyRepresentation,
) -> pb::PublicKeyMaterial {
    use pb::__buffa::oneof::public_key_material::Representation;

    let representation = match public_key {
        PublicKeyRepresentation::JwkJson(value) => Representation::JwkJson(value.clone().into()),
        PublicKeyRepresentation::CoseKey(value) => Representation::CoseKey(value.clone().into()),
        PublicKeyRepresentation::Multikey(value) => Representation::Multikey(value.clone().into()),
        PublicKeyRepresentation::SubjectPublicKeyInfoDer(value) => {
            Representation::SubjectPublicKeyInfoDer(value.clone().into())
        }
        PublicKeyRepresentation::Raw {
            serialization,
            bytes,
        } => Representation::Raw(Box::new(pb::RawPublicKey {
            serialization: EnumValue::from(raw_serialization_to_proto(*serialization)),
            bytes: bytes.clone().into(),
        })),
    };
    pb::PublicKeyMaterial {
        alg: EnumValue::from(algorithm_to_proto(algorithm)),
        representation: Some(representation),
    }
}

/// Convert protobuf public material into its algorithm and representation.
pub fn public_key_material_from_proto(
    key: &pb::PublicKeyMaterial,
) -> Result<(CredentialAlgorithm, PublicKeyRepresentation), ClaimsError> {
    use pb::__buffa::oneof::public_key_material::Representation;

    let algorithm = algorithm_from_proto(key.alg.to_i32())?;
    let representation = match key
        .representation
        .as_ref()
        .ok_or(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ))? {
        Representation::JwkJson(value) => PublicKeyRepresentation::JwkJson(value.to_vec()),
        Representation::CoseKey(value) => PublicKeyRepresentation::CoseKey(value.to_vec()),
        Representation::Multikey(value) => {
            PublicKeyRepresentation::Multikey(value.as_str().to_owned())
        }
        Representation::SubjectPublicKeyInfoDer(value) => {
            PublicKeyRepresentation::SubjectPublicKeyInfoDer(value.to_vec())
        }
        Representation::Raw(value) => PublicKeyRepresentation::Raw {
            serialization: raw_serialization_from_proto(value.serialization.to_i32())?,
            bytes: value.bytes.to_vec(),
        },
    };
    Ok((algorithm, representation))
}

fn key_reference_to_proto(reference: &KeyReference) -> pb::KeyReference {
    use pb::__buffa::oneof::key_reference::Kind;

    let kind = match reference {
        KeyReference::DidVerificationMethod(value) => {
            Kind::DidVerificationMethod(value.clone().into())
        }
        KeyReference::X509Certificate(value) => Kind::X509CertificateDer(value.clone().into()),
        KeyReference::DirectPublicKey => Kind::DirectPublicKey(Box::default()),
    };
    pb::KeyReference { kind: Some(kind) }
}

fn key_reference_from_proto(reference: &pb::KeyReference) -> Result<KeyReference, ClaimsError> {
    use pb::__buffa::oneof::key_reference::Kind;

    match reference.kind.as_ref().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidCommitmentMaterial,
    ))? {
        Kind::DidVerificationMethod(value) => {
            Ok(KeyReference::DidVerificationMethod(value.as_str().to_owned()))
        }
        Kind::X509CertificateDer(value) => Ok(KeyReference::X509Certificate(value.to_vec())),
        Kind::DirectPublicKey(_) => Ok(KeyReference::DirectPublicKey),
    }
}

fn key_assurance_to_proto(assurance: &KeyAssurance) -> pb::KeyAssurance {
    use pb::__buffa::oneof::key_assurance::Kind;

    let kind = match assurance {
        KeyAssurance::None => Kind::None(Box::default()),
        KeyAssurance::KeyAttestation(value) => Kind::KeyAttestation(value.clone().into()),
        KeyAssurance::HardwareAttestation(value) => Kind::HardwareAttestation(value.clone().into()),
        KeyAssurance::X509Chain(values) => Kind::X509Chain(Box::new(pb::X509CertificateChain {
            certificates_der: values.iter().cloned().map(Into::into).collect(),
        })),
    };
    pb::KeyAssurance { kind: Some(kind) }
}

fn key_assurance_from_proto(assurance: &pb::KeyAssurance) -> Result<KeyAssurance, ClaimsError> {
    use pb::__buffa::oneof::key_assurance::Kind;

    match assurance.kind.as_ref().ok_or(ClaimsError::InvalidInput(
        ClaimsInvalidReason::InvalidCommitmentMaterial,
    ))? {
        Kind::None(_) => Ok(KeyAssurance::None),
        Kind::KeyAttestation(value) => Ok(KeyAssurance::KeyAttestation(value.to_vec())),
        Kind::HardwareAttestation(value) => Ok(KeyAssurance::HardwareAttestation(value.to_vec())),
        Kind::X509Chain(value) => Ok(KeyAssurance::X509Chain(
            value
                .certificates_der
                .iter()
                .map(|certificate| certificate.to_vec())
                .collect(),
        )),
    }
}

fn raw_serialization_to_proto(value: RawPublicKeySerialization) -> pb::RawPublicKeySerialization {
    match value {
        RawPublicKeySerialization::FixedWidth => pb::RawPublicKeySerialization::FixedWidth,
        RawPublicKeySerialization::Sec1Compressed => pb::RawPublicKeySerialization::Sec1Compressed,
        RawPublicKeySerialization::Sec1Uncompressed => {
            pb::RawPublicKeySerialization::Sec1Uncompressed
        }
    }
}

fn raw_serialization_from_proto(value: i32) -> Result<RawPublicKeySerialization, ClaimsError> {
    match pb::RawPublicKeySerialization::from_i32(value) {
        Some(pb::RawPublicKeySerialization::FixedWidth) => {
            Ok(RawPublicKeySerialization::FixedWidth)
        }
        Some(pb::RawPublicKeySerialization::Sec1Compressed) => {
            Ok(RawPublicKeySerialization::Sec1Compressed)
        }
        Some(pb::RawPublicKeySerialization::Sec1Uncompressed) => {
            Ok(RawPublicKeySerialization::Sec1Uncompressed)
        }
        _ => Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        )),
    }
}

fn claim_opening_from_proto(opening: &pb::ClaimOpening) -> ClaimOpening {
    ClaimOpening {
        claim_path: opening.claim_path.as_str().to_owned(),
        salt: opening.salt.to_vec(),
        value: opening.value.to_vec(),
        index: opening.index,
        merkle_path: opening.merkle_path.iter().map(|hash| hash.to_vec()).collect(),
    }
}

fn domain_tags_to_proto(tags: &DomainTags) -> pb::DomainTags {
    pb::DomainTags {
        clm: tags.clm.clone().into(),
        leaf: tags.leaf.clone().into(),
        node: tags.node.clone().into(),

    }
}

fn domain_tags_from_proto(tags: &pb::DomainTags) -> DomainTags {
    DomainTags {
        clm: tags.clm.as_ref().to_owned(),
        leaf: tags.leaf.as_ref().to_owned(),
        node: tags.node.as_ref().to_owned(),
    }
}

fn commitment_limits_to_proto(limits: CommitmentLimits) -> pb::CommitmentLimits {
    pb::CommitmentLimits {
        max_value_len: limits.max_value_len,
        salt_len: limits.salt_len,

    }
}
