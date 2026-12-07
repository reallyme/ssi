// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AssuranceLevel, CredentialEnvelope, CredentialError, CredentialInvalidReason, CredentialKind,
    CredentialStatus, CredentialSubject, CredentialSubjectIdentifier, HolderBinding,
    IssuerIdentifier, UnixSeconds, X509SubjectReference, validate_credential_unsigned_envelope,
};
#[cfg(feature = "proto")]
use crate::{
    CredentialProtoField, CredentialProtoReason, PublicKeyIdentity, validate_credential_envelope,
};
#[cfg(feature = "proto")]
use buffa::Enumeration;
use buffa::{EnumValue, Inline, MessageField};
use buffa_types::sensitive::Timestamp;
#[cfg(feature = "proto")]
use reallyme_credential_audit::{
    AuditInfo, IdentityProofing, IssuerCredential, KeyManagement, QeaaPolicies, QtspInfo,
    RevocationPolicy, Sha256Digest,
};
use reallyme_credential_audit::{
    IdentityProofingLevel, IssuerCredentialKind, KeyProtection, QeaaCompliance, QtspRole,
    StatusMethod,
};
#[cfg(feature = "proto")]
use reallyme_credential_claims::{
    Signature, claims_commitment_from_proto, public_key_material_from_proto,
    public_key_ref_from_proto,
};
use reallyme_credential_claims::{
    claims_commitment_to_proto, public_key_material_to_proto, public_key_ref_to_proto,
};
use reallyme_credential_status::StatusPurpose;
use reallyme_ssi_proto::generated::proto::identity::audit::v1 as audit_pb;
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;

/// Convert a native credential envelope into the generated protobuf boundary.
#[cfg(feature = "proto")]
pub fn credential_envelope_to_proto(
    envelope: &CredentialEnvelope,
) -> Result<credential_pb::CredentialEnvelope, CredentialError> {
    validate_credential_envelope(envelope)?;
    let mut proto = project_unsigned_envelope(envelope)?;
    proto.issuer_signature = MessageField::some(signature_to_proto(&envelope.issuer_signature));
    Ok(proto)
}

pub(crate) fn unsigned_envelope_to_proto(
    envelope: &CredentialEnvelope,
) -> Result<credential_pb::CredentialEnvelope, CredentialError> {
    validate_credential_unsigned_envelope(envelope)?;
    project_unsigned_envelope(envelope)
}

fn project_unsigned_envelope(
    envelope: &CredentialEnvelope,
) -> Result<credential_pb::CredentialEnvelope, CredentialError> {
    let claims_commitment =
        claims_commitment_to_proto(&envelope.claims_commitment).map_err(CredentialError::Claims)?;
    let qeaa_compliance = qeaa_compliance_to_proto_field(envelope.qeaa_compliance.as_ref())?;
    Ok(credential_pb::CredentialEnvelope {
        kind: EnumValue::from(credential_kind_to_proto(envelope.kind)),
        profile_id: envelope.profile_id.clone().into(),
        assurance: EnumValue::from(assurance_level_to_proto(envelope.assurance)),
        issuer_identifier: MessageField::some(issuer_identifier_to_proto(
            &envelope.issuer_identifier,
        )),
        issuer_country: envelope.issuer_country.clone().into(),
        valid_from: MessageField::some(timestamp_to_proto(envelope.valid_from)),
        valid_until: MessageField::some(timestamp_to_proto(envelope.valid_until)),
        status: MessageField::some(credential_status_to_proto(&envelope.status)),
        credential_subject: MessageField::some(credential_subject_to_proto(&envelope.subject)),
        claims_commitment: MessageField::some(claims_commitment),
        qeaa_compliance,
        issuer_signature: MessageField::none(),
    })
}

/// Convert a generated protobuf credential envelope into the native semantic model.
#[cfg(feature = "proto")]
pub fn credential_envelope_from_proto(
    envelope: &credential_pb::CredentialEnvelope,
) -> Result<CredentialEnvelope, CredentialError> {
    let status = envelope.status.as_option().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::Status),
    ))?;
    let subject = envelope
        .credential_subject
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::Subject,
        )))?;
    let commitment = envelope
        .claims_commitment
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::ClaimsCommitment,
        )))?;
    let issuer_signature = envelope
        .issuer_signature
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::IssuerSignature,
        )))?;
    let valid_from = envelope
        .valid_from
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::ValidFrom,
        )))?;
    let valid_until = envelope
        .valid_until
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::ValidUntil,
        )))?;

    let out = CredentialEnvelope {
        kind: credential_kind_from_proto(envelope.kind.to_i32())?,
        assurance: assurance_level_from_proto(envelope.assurance.to_i32())?,
        issuer_identifier: issuer_identifier_from_proto(
            envelope
                .issuer_identifier
                .as_option()
                .ok_or(CredentialError::InvalidInput(
                    CredentialInvalidReason::InvalidIssuerId,
                ))?,
        )?,
        valid_from: timestamp_from_proto(valid_from, CredentialProtoField::ValidFrom)?,
        valid_until: timestamp_from_proto(valid_until, CredentialProtoField::ValidUntil)?,
        status: credential_status_from_proto(status)?,
        subject: credential_subject_from_proto(subject)?,
        claims_commitment: claims_commitment_from_proto(commitment)
            .map_err(CredentialError::Claims)?,
        qeaa_compliance: qeaa_compliance_from_proto_field(&envelope.qeaa_compliance)?,
        issuer_signature: signature_from_proto(
            issuer_signature,
            CredentialProtoField::SignatureAlgorithm,
        )?,
        profile_id: envelope.profile_id.as_ref().to_owned(),
        issuer_country: envelope.issuer_country.as_ref().to_owned(),
    };
    validate_credential_envelope(&out)?;
    Ok(out)
}

fn credential_subject_to_proto(subject: &CredentialSubject) -> credential_pb::CredentialSubject {
    credential_pb::CredentialSubject {
        credential_subject_identifier: subject
            .credential_subject_identifier
            .as_ref()
            .map_or_else(MessageField::none, |identifier| {
                MessageField::some(subject_identifier_to_proto(identifier))
            }),
        holder_binding: MessageField::some(holder_binding_to_proto(&subject.holder_binding)),
    }
}

#[cfg(feature = "proto")]
fn credential_subject_from_proto(
    subject: &credential_pb::CredentialSubject,
) -> Result<CredentialSubject, CredentialError> {
    let holder_binding = subject
        .holder_binding
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::SubjectKey,
        )))?;
    Ok(CredentialSubject {
        credential_subject_identifier: subject
            .credential_subject_identifier
            .as_option()
            .map(subject_identifier_from_proto)
            .transpose()?
            .flatten(),
        holder_binding: holder_binding_from_proto(holder_binding)?,
    })
}

/// Convert a native credential status reference into the generated protobuf boundary.
pub fn credential_status_to_proto(status: &CredentialStatus) -> credential_pb::CredentialStatus {
    credential_pb::CredentialStatus {
        status_list_url: status.status_list_url.clone().into(),
        status_list_id: status.status_list_id.to_vec().into(),
        status_list_index: status.status_list_index,
        purpose: EnumValue::from(status_purpose_to_proto(status.purpose)),
    }
}

/// Convert a generated credential status reference into the native semantic model.
#[cfg(feature = "proto")]
pub fn credential_status_from_proto(
    status: &credential_pb::CredentialStatus,
) -> Result<CredentialStatus, CredentialError> {
    Ok(CredentialStatus {
        status_list_id: sha256_from_slice(
            status.status_list_id.as_slice(),
            CredentialProtoField::FixedBytes,
        )?,
        status_list_index: status.status_list_index,
        purpose: status_purpose_from_proto(status.purpose.to_i32())?,
        status_list_url: status.status_list_url.as_ref().to_owned(),
    })
}

#[cfg(feature = "proto")]
fn signature_to_proto(signature: &Signature) -> credential_pb::Signature {
    credential_pb::Signature {
        verification_key: MessageField::some(public_key_ref_to_proto(&signature.verification_key)),
        raw_rs: signature.raw_rs.clone().into(),
    }
}

#[cfg(feature = "proto")]
fn signature_from_proto(
    signature: &credential_pb::Signature,
    field: CredentialProtoField,
) -> Result<Signature, CredentialError> {
    let verification_key = signature
        .verification_key
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            field,
        )))?;
    Ok(Signature {
        verification_key: public_key_ref_from_proto(verification_key)
            .map_err(CredentialError::Claims)?,
        raw_rs: signature.raw_rs.to_vec(),
    })
}

/// Convert a credential issuer identifier into protobuf.
pub fn issuer_identifier_to_proto(reference: &IssuerIdentifier) -> credential_pb::IssuerIdentifier {
    use credential_pb::__buffa::oneof::issuer_identifier::Kind;

    let kind = match reference {
        IssuerIdentifier::Did(value) => Kind::Did(value.clone().into()),
        IssuerIdentifier::X509Subject(value) => {
            Kind::X509Subject(Box::new(x509_subject_reference_to_proto(value)))
        }
        IssuerIdentifier::PublicKey(value) => Kind::PublicKey(Box::new(
            public_key_material_to_proto(value.alg, &value.public_key),
        )),
        IssuerIdentifier::FederationEntityId(value) => {
            Kind::FederationEntityId(value.clone().into())
        }
        IssuerIdentifier::OpaqueIdentifier(value) => Kind::OpaqueIdentifier(value.clone().into()),
        IssuerIdentifier::Uri(value) => Kind::Uri(value.clone().into()),
    };
    credential_pb::IssuerIdentifier { kind: Some(kind) }
}

/// Convert a protobuf credential issuer identifier into the semantic model.
#[cfg(feature = "proto")]
pub fn issuer_identifier_from_proto(
    reference: &credential_pb::IssuerIdentifier,
) -> Result<IssuerIdentifier, CredentialError> {
    use credential_pb::__buffa::oneof::issuer_identifier::Kind;

    match reference
        .kind
        .as_ref()
        .ok_or(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidIssuerId,
        ))? {
        Kind::Did(value) => Ok(IssuerIdentifier::Did(value.as_ref().to_owned())),
        Kind::X509Subject(value) => Ok(IssuerIdentifier::X509Subject(
            x509_subject_reference_from_proto(value)?,
        )),
        Kind::PublicKey(value) => {
            let (alg, public_key) =
                public_key_material_from_proto(value).map_err(CredentialError::Claims)?;
            Ok(IssuerIdentifier::PublicKey(PublicKeyIdentity {
                alg,
                public_key,
            }))
        }
        Kind::FederationEntityId(value) => Ok(IssuerIdentifier::FederationEntityId(
            value.as_ref().to_owned(),
        )),
        Kind::OpaqueIdentifier(value) => Ok(IssuerIdentifier::OpaqueIdentifier(
            value.as_ref().to_owned(),
        )),
        Kind::Uri(value) => Ok(IssuerIdentifier::Uri(value.as_ref().to_owned())),
    }
}

/// Convert an optional credential subject identifier into protobuf.
pub fn subject_identifier_to_proto(
    reference: &CredentialSubjectIdentifier,
) -> credential_pb::CredentialSubjectIdentifier {
    use credential_pb::__buffa::oneof::credential_subject_identifier::Kind;

    let kind = match reference {
        CredentialSubjectIdentifier::Did(value) => Kind::Did(value.clone().into()),
        CredentialSubjectIdentifier::X509Subject(value) => {
            Kind::X509Subject(Box::new(x509_subject_reference_to_proto(value)))
        }
        CredentialSubjectIdentifier::PublicKey(value) => Kind::PublicKey(Box::new(
            public_key_material_to_proto(value.alg, &value.public_key),
        )),
        CredentialSubjectIdentifier::FederationEntityId(value) => {
            Kind::FederationEntityId(value.clone().into())
        }
        CredentialSubjectIdentifier::OpaqueIdentifier(value) => {
            Kind::OpaqueIdentifier(value.clone().into())
        }
        CredentialSubjectIdentifier::Uri(value) => Kind::Uri(value.clone().into()),
    };
    credential_pb::CredentialSubjectIdentifier { kind: Some(kind) }
}

/// Convert a protobuf credential subject identifier into the semantic model.
#[cfg(feature = "proto")]
pub fn subject_identifier_from_proto(
    reference: &credential_pb::CredentialSubjectIdentifier,
) -> Result<Option<CredentialSubjectIdentifier>, CredentialError> {
    use credential_pb::__buffa::oneof::credential_subject_identifier::Kind;

    let identifier = match reference
        .kind
        .as_ref()
        .ok_or(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidSubjectId,
        ))? {
        Kind::Did(value) => CredentialSubjectIdentifier::Did(value.as_ref().to_owned()),
        Kind::X509Subject(value) => {
            CredentialSubjectIdentifier::X509Subject(x509_subject_reference_from_proto(value)?)
        }
        Kind::PublicKey(value) => {
            let (alg, public_key) =
                public_key_material_from_proto(value).map_err(CredentialError::Claims)?;
            CredentialSubjectIdentifier::PublicKey(PublicKeyIdentity { alg, public_key })
        }
        Kind::FederationEntityId(value) => {
            CredentialSubjectIdentifier::FederationEntityId(value.as_ref().to_owned())
        }
        Kind::OpaqueIdentifier(value) => {
            CredentialSubjectIdentifier::OpaqueIdentifier(value.as_ref().to_owned())
        }
        Kind::Uri(value) => CredentialSubjectIdentifier::Uri(value.as_ref().to_owned()),
        Kind::OmittedIdentifier(_) => return Ok(None),
    };
    Ok(Some(identifier))
}

/// Convert an explicit holder binding into protobuf.
pub fn holder_binding_to_proto(binding: &HolderBinding) -> credential_pb::HolderBinding {
    use credential_pb::__buffa::oneof::holder_binding::Mode;

    let mode = match binding {
        HolderBinding::CryptographicKey(value) => {
            Mode::CryptographicKey(Box::new(public_key_ref_to_proto(value)))
        }
        HolderBinding::ClaimsBased(claim_ids) => {
            Mode::ClaimsBased(Box::new(credential_pb::ClaimsBasedHolderBinding {
                claim_ids: claim_ids.iter().cloned().map(Into::into).collect(),
            }))
        }
        HolderBinding::BearerWithoutBinding => Mode::Bearer(Box::default()),
    };
    credential_pb::HolderBinding { mode: Some(mode) }
}

/// Convert a protobuf holder binding into the semantic model.
#[cfg(feature = "proto")]
pub fn holder_binding_from_proto(
    binding: &credential_pb::HolderBinding,
) -> Result<HolderBinding, CredentialError> {
    use credential_pb::__buffa::oneof::holder_binding::Mode;

    match binding.mode.as_ref().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::SubjectKey),
    ))? {
        Mode::CryptographicKey(value) => Ok(HolderBinding::CryptographicKey(
            public_key_ref_from_proto(value).map_err(CredentialError::Claims)?,
        )),
        Mode::ClaimsBased(value) => Ok(HolderBinding::ClaimsBased(
            value
                .claim_ids
                .iter()
                .map(|id| id.as_ref().to_owned())
                .collect(),
        )),
        Mode::Bearer(_) => Ok(HolderBinding::BearerWithoutBinding),
    }
}

fn x509_subject_reference_to_proto(
    reference: &X509SubjectReference,
) -> credential_pb::X509SubjectReference {
    use credential_pb::__buffa::oneof::x509subject_reference::Reference;

    let reference = match reference {
        X509SubjectReference::CertificateSha256(value) => {
            Reference::CertificateSha256(value.to_vec().into())
        }
        X509SubjectReference::IssuerAndSerial {
            issuer_name_der,
            serial_number,
        } => Reference::IssuerAndSerial(Box::new(credential_pb::X509IssuerAndSerial {
            issuer_name_der: issuer_name_der.clone().into(),
            serial_number: serial_number.clone().into(),
        })),
        X509SubjectReference::ValidatedCertificateDer(value) => {
            Reference::ValidatedCertificateDer(value.clone().into())
        }
    };
    credential_pb::X509SubjectReference {
        reference: Some(reference),
    }
}

#[cfg(feature = "proto")]
fn x509_subject_reference_from_proto(
    reference: &credential_pb::X509SubjectReference,
) -> Result<X509SubjectReference, CredentialError> {
    use credential_pb::__buffa::oneof::x509subject_reference::Reference;

    match reference.reference.as_ref().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::Subject),
    ))? {
        Reference::CertificateSha256(value) => Ok(X509SubjectReference::CertificateSha256(
            <[u8; 32]>::try_from(value.as_slice()).map_err(|_| {
                CredentialError::Proto(CredentialProtoReason::InvalidFixedBytes(
                    CredentialProtoField::FixedBytes,
                ))
            })?,
        )),
        Reference::IssuerAndSerial(value) => Ok(X509SubjectReference::IssuerAndSerial {
            issuer_name_der: value.issuer_name_der.to_vec(),
            serial_number: value.serial_number.to_vec(),
        }),
        Reference::ValidatedCertificateDer(value) => Ok(
            X509SubjectReference::ValidatedCertificateDer(value.to_vec()),
        ),
    }
}

fn qeaa_compliance_to_proto_field(
    qeaa: Option<&QeaaCompliance>,
) -> Result<MessageField<audit_pb::QeaaCompliance, Inline<audit_pb::QeaaCompliance>>, CredentialError>
{
    qeaa.map(qeaa_compliance_to_proto)
        .transpose()
        .map(|value| value.map_or_else(MessageField::none, MessageField::some))
}

#[cfg(feature = "proto")]
fn qeaa_compliance_from_proto_field(
    qeaa: &MessageField<audit_pb::QeaaCompliance, Inline<audit_pb::QeaaCompliance>>,
) -> Result<Option<QeaaCompliance>, CredentialError> {
    qeaa.as_option().map(qeaa_compliance_from_proto).transpose()
}

fn qeaa_compliance_to_proto(
    qeaa: &QeaaCompliance,
) -> Result<audit_pb::QeaaCompliance, CredentialError> {
    Ok(audit_pb::QeaaCompliance {
        qtsp: MessageField::some(audit_pb::QtspInfo {
            tsp_name: qeaa.qtsp.tsp_name.clone().into(),
            tsp_id: qeaa.qtsp.tsp_id.clone().into(),
            tsp_role: EnumValue::from(qtsp_role_to_proto(qeaa.qtsp.tsp_role)),
        }),
        policies: MessageField::some(audit_pb::QeaaPolicies {
            policy_id: qeaa.policies.policy_id.clone().into(),
            standards: qeaa
                .policies
                .standards
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
        }),
        issuer_credential: MessageField::some(audit_pb::IssuerCredential {
            kind: EnumValue::from(issuer_credential_kind_to_proto(qeaa.issuer_credential.kind)),
            cert_fingerprint_sha256: qeaa
                .issuer_credential
                .cert_fingerprint_sha256
                .to_vec()
                .into(),
            cert_chain_der: qeaa
                .issuer_credential
                .cert_chain_der
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
            trusted_list_ref: qeaa.issuer_credential.trusted_list_ref.clone().into(),
            policy_oids: qeaa
                .issuer_credential
                .policy_oids
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
            qcstatements_oids: qeaa
                .issuer_credential
                .qcstatements_oids
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
        }),
        key_management: MessageField::some(audit_pb::KeyManagement {
            signing_key_id: qeaa.key_management.signing_key_id.clone().into(),
            protection: EnumValue::from(key_protection_to_proto(qeaa.key_management.protection)),
        }),
        identity_proofing: MessageField::some(audit_pb::IdentityProofing {
            standard: qeaa.identity_proofing.standard.clone().into(),
            loip: EnumValue::from(identity_proofing_level_to_proto(
                qeaa.identity_proofing.loip,
            )),
            evidence_ref: qeaa.identity_proofing.evidence_ref.clone().into(),
            evidence_hash: qeaa.identity_proofing.evidence_hash.to_vec().into(),
        }),
        audit: MessageField::some(audit_pb::AuditInfo {
            audit_standard: qeaa.audit.audit_standard.clone().into(),
            audit_report_ref: qeaa.audit.audit_report_ref.clone().into(),
            audit_report_hash: qeaa.audit.audit_report_hash.to_vec().into(),
            period_from_unix: qeaa.audit.period_from_unix,
            period_to_unix: qeaa.audit.period_to_unix,
        }),
        revocation: MessageField::some(audit_pb::RevocationPolicy {
            status_method: EnumValue::from(status_method_to_proto(qeaa.revocation.status_method)),
            signing_key_id: qeaa.revocation.signing_key_id.clone().into(),
            max_status_age_seconds: qeaa.revocation.max_status_age_seconds,
        }),
    })
}
