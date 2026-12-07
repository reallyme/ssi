// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Enumeration, MessageField, ProtoBox};
use reallyme_codec::cbor::{CborValue, encode_dag_cbor};
use reallyme_crypto::{core::HashAlgorithm, dispatch::hash_digest};
use reallyme_ssi_proto::generated::proto::identity::{audit::v1 as audit, credential::v1 as pb};
use zeroize::Zeroizing;

use crate::{
    CredentialCanonicalReason, CredentialEnvelope, CredentialError,
    proto::unsigned_envelope_to_proto,
};

fn field<T: Default, Storage: ProtoBox<T>>(
    value: &MessageField<T, Storage>,
) -> Result<&T, CredentialError> {
    present(value.as_option())
}

fn present<T>(value: Option<T>) -> Result<T, CredentialError> {
    value.ok_or_else(canonical_encoding_error)
}

fn known<E: Enumeration>(value: EnumValue<E>) -> Result<E, CredentialError> {
    present(value.as_known())
}

/// Produce canonical CBOR bytes covered by the issuer signature.
///
/// The issuer signature is intentionally excluded. All other public envelope
/// fields, including QEAA evidence when present, use the frozen v1 signing
/// labels.
pub fn credential_signing_payload(
    envelope: &CredentialEnvelope,
) -> Result<Vec<u8>, CredentialError> {
    let proto = unsigned_envelope_to_proto(envelope)?;
    encode_dag_cbor(&credential_envelope_to_cbor(&proto)?)
        .map_err(|_| CredentialError::Canonical(CredentialCanonicalReason::Encoding))
}

/// Compute `SHA-256(credential_signing_payload(envelope))`.
pub fn credential_envelope_hash(
    envelope: &CredentialEnvelope,
) -> Result<[u8; 32], CredentialError> {
    let payload = Zeroizing::new(credential_signing_payload(envelope)?);
    let digest = hash_digest(HashAlgorithm::Sha2_256, payload.as_slice()).map_err(|error| {
        CredentialError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                error.reason(),
                (CredentialError::Canonical(CredentialCanonicalReason::Hash)).into(),
            ),
        )
    })?;
    <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| CredentialError::Canonical(CredentialCanonicalReason::Hash))
}

fn credential_envelope_to_cbor(
    envelope: &pb::CredentialEnvelope,
) -> Result<CborValue, CredentialError> {
    // Exhaustive destructuring forces a signing-profile decision when the
    // authoritative message gains another field.
    let pb::CredentialEnvelope {
        kind,
        profile_id,
        assurance,
        issuer_identifier,
        issuer_country,
        valid_from,
        valid_until,
        status,
        credential_subject,
        claims_commitment,
        qeaa_compliance,
        issuer_signature: _,
    } = envelope;
    let valid_from = field(valid_from)?.seconds;
    let valid_until = field(valid_until)?.seconds;

    let mut entries = vec![
        (
            "kind".to_owned(),
            CborValue::String(kind_label(known(*kind)?)?.to_owned()),
        ),
        (
            "profileId".to_owned(),
            CborValue::String(profile_id.as_ref().to_owned()),
        ),
        (
            "assurance".to_owned(),
            CborValue::String(assurance_label(known(*assurance)?)?.to_owned()),
        ),
        (
            "issuerReference".to_owned(),
            issuer_identifier_to_cbor(field(issuer_identifier)?)?,
        ),
        (
            "issuerCountry".to_owned(),
            CborValue::String(issuer_country.as_ref().to_owned()),
        ),
        ("validFrom".to_owned(), CborValue::Int(valid_from)),
        ("validUntil".to_owned(), CborValue::Int(valid_until)),
        (
            "status".to_owned(),
            credential_status_to_cbor(field(status)?)?,
        ),
        (
            "subject".to_owned(),
            credential_subject_to_cbor(field(credential_subject)?)?,
        ),
        (
            "claimsCommitment".to_owned(),
            claims_commitment_to_cbor(field(claims_commitment)?)?,
        ),
    ];

    if let Some(qeaa) = qeaa_compliance.as_option() {
        entries.push(("qeaaCompliance".to_owned(), qeaa_compliance_to_cbor(qeaa)?));
    }

    Ok(CborValue::Map(entries))
}

fn credential_subject_to_cbor(
    subject: &pb::CredentialSubject,
) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "subjectReference".to_owned(),
            match subject.credential_subject_identifier.as_option() {
                Some(identifier) => subject_identifier_to_cbor(identifier)?,
                None => identifier_to_cbor("absent", CborValue::Bool(true)),
            },
        ),
        (
            "holderBinding".to_owned(),
            holder_binding_to_cbor(field(&subject.holder_binding)?)?,
        ),
    ]))
}

fn credential_status_to_cbor(status: &pb::CredentialStatus) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "statusListUrl".to_owned(),
            CborValue::String(status.status_list_url.as_ref().to_owned()),
        ),
        (
            "statusListId".to_owned(),
            CborValue::Bytes(status.status_list_id.to_vec()),
        ),
        (
            "statusListIndex".to_owned(),
            CborValue::Int(i64::try_from(status.status_list_index).map_err(|_| {
                CredentialError::Canonical(CredentialCanonicalReason::IntegerOutOfRange)
            })?),
        ),
        (
            "purpose".to_owned(),
            CborValue::String(status_purpose_label(known(status.purpose)?)?.to_owned()),
        ),
    ]))
}

fn claims_commitment_to_cbor(
    commitment: &pb::ClaimsCommitment,
) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "merkleRoot".to_owned(),
            CborValue::Bytes(commitment.merkle_root.to_vec()),
        ),
        (
            "claimsetId".to_owned(),
            CborValue::String(commitment.claimset_id.as_ref().to_owned()),
        ),
        (
            "hashAlg".to_owned(),
            CborValue::String(commitment.hash_alg.as_ref().to_owned()),
        ),
        (
            "valueEncoding".to_owned(),
            CborValue::String(commitment.value_encoding.as_ref().to_owned()),
        ),
        (
            "domainTags".to_owned(),
            domain_tags_to_cbor(field(&commitment.domain_tags)?),
        ),
        (
            "limits".to_owned(),
            commitment_limits_to_cbor(field(&commitment.limits)?),
        ),
    ]))
}

fn domain_tags_to_cbor(tags: &pb::DomainTags) -> CborValue {
    CborValue::Map(vec![
        (
            "clm".to_owned(),
            CborValue::String(tags.clm.as_ref().to_owned()),
        ),
        (
            "leaf".to_owned(),
            CborValue::String(tags.leaf.as_ref().to_owned()),
        ),
        (
            "node".to_owned(),
            CborValue::String(tags.node.as_ref().to_owned()),
        ),
    ])
}

fn commitment_limits_to_cbor(limits: &pb::CommitmentLimits) -> CborValue {
    CborValue::Map(vec![
        (
            "maxValueLen".to_owned(),
            CborValue::Int(i64::from(limits.max_value_len)),
        ),
        (
            "saltLen".to_owned(),
            CborValue::Int(i64::from(limits.salt_len)),
        ),
    ])
}

fn public_key_ref_to_cbor(key: &pb::PublicKeyRef) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "alg".to_owned(),
            CborValue::String(
                credential_algorithm_label(known(field(&key.public_key)?.alg)?).to_owned(),
            ),
        ),
        (
            "reference".to_owned(),
            key_reference_to_cbor(field(&key.reference)?)?,
        ),
        (
            "publicKey".to_owned(),
            public_key_representation_to_cbor(field(&key.public_key)?)?,
        ),
        (
            "assurance".to_owned(),
            key_assurance_to_cbor(field(&key.assurance)?)?,
        ),
    ]))
}

fn issuer_identifier_to_cbor(
    reference: &pb::IssuerIdentifier,
) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::issuer_identifier::Kind;

    let (kind, value) = match present(reference.kind.as_ref())? {
        Kind::Did(value) => ("did", CborValue::String(value.as_ref().to_owned())),
        Kind::X509Subject(value) => ("x509Subject", x509_subject_to_cbor(value)?),
        Kind::PublicKey(value) => ("publicKey", public_key_identity_to_cbor(value)?),
        Kind::FederationEntityId(value) => (
            "federationEntityId",
            CborValue::String(value.as_ref().to_owned()),
        ),
        Kind::OpaqueIdentifier(value) => (
            "opaqueIdentifier",
            CborValue::String(value.as_ref().to_owned()),
        ),
        Kind::Uri(value) => ("uri", CborValue::String(value.as_ref().to_owned())),
    };
    Ok(identifier_to_cbor(kind, value))
}

fn subject_identifier_to_cbor(
    reference: &pb::CredentialSubjectIdentifier,
) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::credential_subject_identifier::Kind;

    let (kind, value) = match present(reference.kind.as_ref())? {
        Kind::Did(value) => ("did", CborValue::String(value.as_ref().to_owned())),
        Kind::X509Subject(value) => ("x509Subject", x509_subject_to_cbor(value)?),
        Kind::PublicKey(value) => ("publicKey", public_key_identity_to_cbor(value)?),
        Kind::FederationEntityId(value) => (
            "federationEntityId",
            CborValue::String(value.as_ref().to_owned()),
        ),
        Kind::OpaqueIdentifier(value) => (
            "opaqueIdentifier",
            CborValue::String(value.as_ref().to_owned()),
        ),
        Kind::Uri(value) => ("uri", CborValue::String(value.as_ref().to_owned())),
        Kind::OmittedIdentifier(_) => ("absent", CborValue::Bool(true)),
    };
    Ok(identifier_to_cbor(kind, value))
}

// These labels are part of the v1 issuer signing transcript.
fn identifier_to_cbor(kind: &str, value: CborValue) -> CborValue {
    CborValue::Map(vec![
        ("kind".to_owned(), CborValue::String(kind.to_owned())),
        ("value".to_owned(), value),
    ])
}

fn public_key_identity_to_cbor(
    identity: &pb::PublicKeyMaterial,
) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "alg".to_owned(),
            CborValue::String(credential_algorithm_label(known(identity.alg)?).to_owned()),
        ),
        (
            "representation".to_owned(),
            public_key_representation_to_cbor(identity)?,
        ),
    ]))
}

fn x509_subject_to_cbor(
    reference: &pb::X509SubjectReference,
) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::x509subject_reference::Reference;

    let (kind, value) = match present(reference.reference.as_ref())? {
        Reference::CertificateSha256(value) => {
            ("certificateSha256", CborValue::Bytes(value.to_vec()))
        }
        Reference::IssuerAndSerial(identifier) => (
            "issuerAndSerial",
            CborValue::Map(vec![
                (
                    "issuerNameDer".to_owned(),
                    CborValue::Bytes(identifier.issuer_name_der.to_vec()),
                ),
                (
                    "serialNumber".to_owned(),
                    CborValue::Bytes(identifier.serial_number.to_vec()),
                ),
            ]),
        ),
        Reference::ValidatedCertificateDer(value) => {
            ("validatedCertificateDer", CborValue::Bytes(value.to_vec()))
        }
    };
    Ok(CborValue::Map(vec![
        ("kind".to_owned(), CborValue::String(kind.to_owned())),
        ("value".to_owned(), value),
    ]))
}

fn holder_binding_to_cbor(binding: &pb::HolderBinding) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::holder_binding::Mode;

    Ok(match present(binding.mode.as_ref())? {
        Mode::CryptographicKey(key) => CborValue::Map(vec![
            (
                "mode".to_owned(),
                CborValue::String("cryptographicKey".to_owned()),
            ),
            ("key".to_owned(), public_key_ref_to_cbor(key)?),
        ]),
        Mode::ClaimsBased(claims) => CborValue::Map(vec![
            (
                "mode".to_owned(),
                CborValue::String("claimsBased".to_owned()),
            ),
            ("claims".to_owned(), string_array_to_cbor(&claims.claim_ids)),
        ]),
        Mode::Bearer(_) => CborValue::Map(vec![(
            "mode".to_owned(),
            CborValue::String("bearer".to_owned()),
        )]),
    })
}

fn key_reference_to_cbor(reference: &pb::KeyReference) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::key_reference::Kind;

    Ok(match present(reference.kind.as_ref())? {
        Kind::DidVerificationMethod(value) => CborValue::Map(vec![
            (
                "kind".to_owned(),
                CborValue::String("didVerificationMethod".to_owned()),
            ),
            (
                "value".to_owned(),
                CborValue::String(value.as_str().to_owned()),
            ),
        ]),
        Kind::X509CertificateDer(value) => CborValue::Map(vec![
            (
                "kind".to_owned(),
                CborValue::String("x509Certificate".to_owned()),
            ),
            ("value".to_owned(), CborValue::Bytes(value.to_vec())),
        ]),
        Kind::DirectPublicKey(_) => CborValue::Map(vec![(
            "kind".to_owned(),
            CborValue::String("directPublicKey".to_owned()),
        )]),
    })
}

fn public_key_representation_to_cbor(
    representation: &pb::PublicKeyMaterial,
) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::public_key_material::Representation;

    let (kind, value) = match present(representation.representation.as_ref())? {
        Representation::JwkJson(value) => ("jwk", CborValue::Bytes(value.to_vec())),
        Representation::CoseKey(value) => ("coseKey", CborValue::Bytes(value.to_vec())),
        Representation::Multikey(value) => {
            ("multikey", CborValue::String(value.as_str().to_owned()))
        }
        Representation::SubjectPublicKeyInfoDer(value) => {
            ("spkiDer", CborValue::Bytes(value.to_vec()))
        }
        Representation::Raw(raw) => {
            let serialization = match known(raw.serialization)? {
                pb::RawPublicKeySerialization::FixedWidth => "fixedWidth",
                pb::RawPublicKeySerialization::Sec1Compressed => "sec1Compressed",
                pb::RawPublicKeySerialization::Sec1Uncompressed => "sec1Uncompressed",
                pb::RawPublicKeySerialization::Unspecified => {
                    return Err(canonical_encoding_error());
                }
            };
            (
                "raw",
                CborValue::Map(vec![
                    (
                        "serialization".to_owned(),
                        CborValue::String(serialization.to_owned()),
                    ),
                    ("bytes".to_owned(), CborValue::Bytes(raw.bytes.to_vec())),
                ]),
            )
        }
    };
    Ok(CborValue::Map(vec![
        ("kind".to_owned(), CborValue::String(kind.to_owned())),
        ("value".to_owned(), value),
    ]))
}

fn key_assurance_to_cbor(assurance: &pb::KeyAssurance) -> Result<CborValue, CredentialError> {
    use pb::__buffa::oneof::key_assurance::Kind;

    Ok(match present(assurance.kind.as_ref())? {
        Kind::None(_) => CborValue::Map(vec![(
            "type".to_owned(),
            CborValue::String("none".to_owned()),
        )]),
        Kind::KeyAttestation(value) => CborValue::Map(vec![
            (
                "type".to_owned(),
                CborValue::String("keyAttestation".to_owned()),
            ),
            ("evidence".to_owned(), CborValue::Bytes(value.to_vec())),
        ]),
        Kind::HardwareAttestation(value) => CborValue::Map(vec![
            (
                "type".to_owned(),
                CborValue::String("hardwareAttestation".to_owned()),
            ),
            ("evidence".to_owned(), CborValue::Bytes(value.to_vec())),
        ]),
        Kind::X509Chain(values) => CborValue::Map(vec![
            ("type".to_owned(), CborValue::String("x509Chain".to_owned())),
            (
                "certificates".to_owned(),
                bytes_array_to_cbor(&values.certificates_der),
            ),
        ]),
    })
}

fn qeaa_compliance_to_cbor(qeaa: &audit::QeaaCompliance) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        ("qtsp".to_owned(), qtsp_info_to_cbor(field(&qeaa.qtsp)?)?),
        (
            "policies".to_owned(),
            qeaa_policies_to_cbor(field(&qeaa.policies)?),
        ),
        (
            "issuerCredential".to_owned(),
            issuer_credential_to_cbor(field(&qeaa.issuer_credential)?)?,
        ),
        (
            "keyManagement".to_owned(),
            key_management_to_cbor(field(&qeaa.key_management)?)?,
        ),
        (
            "identityProofing".to_owned(),
            identity_proofing_to_cbor(field(&qeaa.identity_proofing)?)?,
        ),
        ("audit".to_owned(), audit_info_to_cbor(field(&qeaa.audit)?)?),
        (
            "revocation".to_owned(),
            revocation_policy_to_cbor(field(&qeaa.revocation)?)?,
        ),
    ]))
}

fn qtsp_info_to_cbor(qtsp: &audit::QtspInfo) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "tspName".to_owned(),
            CborValue::String(qtsp.tsp_name.as_ref().to_owned()),
        ),
        (
            "tspId".to_owned(),
            CborValue::String(qtsp.tsp_id.as_ref().to_owned()),
        ),
        (
            "tspRole".to_owned(),
            CborValue::String(qtsp_role_label(known(qtsp.tsp_role)?).to_owned()),
        ),
    ]))
}

fn qeaa_policies_to_cbor(policies: &audit::QeaaPolicies) -> CborValue {
    CborValue::Map(vec![
        (
            "policyId".to_owned(),
            CborValue::String(policies.policy_id.as_ref().to_owned()),
        ),
        (
            "standards".to_owned(),
            string_array_to_cbor(&policies.standards),
        ),
    ])
}
