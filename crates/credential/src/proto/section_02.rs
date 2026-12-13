// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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

/// Convert generated QEAA evidence into the validated native audit model.
#[cfg(feature = "proto")]
pub fn qeaa_compliance_from_proto(
    qeaa: &audit_pb::QeaaCompliance,
) -> Result<QeaaCompliance, CredentialError> {
    let qtsp = qeaa.qtsp.as_option().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::QeaaCompliance),
    ))?;
    let policies = qeaa.policies.as_option().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::QeaaCompliance),
    ))?;
    let issuer_credential = qeaa
        .issuer_credential
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::QeaaCompliance,
        )))?;
    let key_management = qeaa
        .key_management
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::QeaaCompliance,
        )))?;
    let identity_proofing = qeaa
        .identity_proofing
        .as_option()
        .ok_or(CredentialError::Proto(CredentialProtoReason::MissingField(
            CredentialProtoField::QeaaCompliance,
        )))?;
    let audit = qeaa.audit.as_option().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::QeaaCompliance),
    ))?;
    let revocation = qeaa.revocation.as_option().ok_or(CredentialError::Proto(
        CredentialProtoReason::MissingField(CredentialProtoField::QeaaCompliance),
    ))?;

    Ok(QeaaCompliance {
        qtsp: QtspInfo {
            tsp_role: qtsp_role_from_proto(qtsp.tsp_role.to_i32())?,
            tsp_name: qtsp.tsp_name.as_ref().to_owned(),
            tsp_id: qtsp.tsp_id.as_ref().to_owned(),
        },
        policies: QeaaPolicies {
            policy_id: policies.policy_id.as_ref().to_owned(),
            standards: policies
                .standards
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
        },
        issuer_credential: IssuerCredential {
            kind: issuer_credential_kind_from_proto(issuer_credential.kind.to_i32())?,
            cert_fingerprint_sha256: sha256_from_slice(
                issuer_credential.cert_fingerprint_sha256.as_slice(),
                CredentialProtoField::FixedBytes,
            )?,
            cert_chain_der: issuer_credential
                .cert_chain_der
                .iter()
                .map(|value| value.to_vec())
                .collect(),
            trusted_list_ref: issuer_credential.trusted_list_ref.as_ref().to_owned(),
            policy_oids: issuer_credential
                .policy_oids
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
            qcstatements_oids: issuer_credential
                .qcstatements_oids
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
        },
        key_management: KeyManagement {
            protection: key_protection_from_proto(key_management.protection.to_i32())?,
            signing_key_id: key_management.signing_key_id.as_ref().to_owned(),
        },
        identity_proofing: IdentityProofing {
            loip: identity_proofing_level_from_proto(identity_proofing.loip.to_i32())?,
            evidence_hash: sha256_from_slice(
                identity_proofing.evidence_hash.as_slice(),
                CredentialProtoField::FixedBytes,
            )?,
            standard: identity_proofing.standard.as_ref().to_owned(),
            evidence_ref: identity_proofing.evidence_ref.as_ref().to_owned(),
        },
        audit: AuditInfo {
            audit_report_hash: sha256_from_slice(
                audit.audit_report_hash.as_slice(),
                CredentialProtoField::FixedBytes,
            )?,
            audit_standard: audit.audit_standard.as_ref().to_owned(),
            audit_report_ref: audit.audit_report_ref.as_ref().to_owned(),
            period_from_unix: audit.period_from_unix,
            period_to_unix: audit.period_to_unix,
        },
        revocation: RevocationPolicy {
            status_method: status_method_from_proto(revocation.status_method.to_i32())?,
            signing_key_id: revocation.signing_key_id.as_ref().to_owned(),
            max_status_age_seconds: revocation.max_status_age_seconds,
        },
    })
}

fn timestamp_to_proto(value: UnixSeconds) -> Timestamp {
    Timestamp {
        seconds: value,
        nanos: 0,
    }
}

#[cfg(feature = "proto")]
fn timestamp_from_proto(
    value: &Timestamp,
    field: CredentialProtoField,
) -> Result<UnixSeconds, CredentialError> {
    if value.nanos != 0 {
        return Err(CredentialError::Proto(
            CredentialProtoReason::InvalidTimestamp(field),
        ));
    }
    Ok(value.seconds)
}

#[cfg(feature = "proto")]
fn sha256_from_slice(
    value: &[u8],
    field: CredentialProtoField,
) -> Result<Sha256Digest, CredentialError> {
    <Sha256Digest>::try_from(value)
        .map_err(|_| CredentialError::Proto(CredentialProtoReason::InvalidFixedBytes(field)))
}

fn credential_kind_to_proto(kind: CredentialKind) -> credential_pb::CredentialKind {
    match kind {
        CredentialKind::Generic => credential_pb::CredentialKind::Generic,
        CredentialKind::Pid => credential_pb::CredentialKind::Pid,
        CredentialKind::Eaa => credential_pb::CredentialKind::Eaa,
        CredentialKind::Qeaa => credential_pb::CredentialKind::Qeaa,
    }
}

#[cfg(feature = "proto")]
fn credential_kind_from_proto(value: i32) -> Result<CredentialKind, CredentialError> {
    match credential_pb::CredentialKind::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::Kind),
    ))? {
        credential_pb::CredentialKind::Pid => Ok(CredentialKind::Pid),
        credential_pb::CredentialKind::Eaa => Ok(CredentialKind::Eaa),
        credential_pb::CredentialKind::Qeaa => Ok(CredentialKind::Qeaa),
        credential_pb::CredentialKind::Generic => Ok(CredentialKind::Generic),
        credential_pb::CredentialKind::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::Kind),
        )),
    }
}

fn assurance_level_to_proto(assurance: AssuranceLevel) -> credential_pb::AssuranceLevel {
    match assurance {
        AssuranceLevel::Basic => credential_pb::AssuranceLevel::Basic,
        AssuranceLevel::Substantial => credential_pb::AssuranceLevel::Substantial,
        AssuranceLevel::High => credential_pb::AssuranceLevel::High,
    }
}

#[cfg(feature = "proto")]
fn assurance_level_from_proto(value: i32) -> Result<AssuranceLevel, CredentialError> {
    match credential_pb::AssuranceLevel::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::Assurance),
    ))? {
        credential_pb::AssuranceLevel::Substantial => Ok(AssuranceLevel::Substantial),
        credential_pb::AssuranceLevel::High => Ok(AssuranceLevel::High),
        credential_pb::AssuranceLevel::Basic => Ok(AssuranceLevel::Basic),
        credential_pb::AssuranceLevel::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::Assurance),
        )),
    }
}

fn status_purpose_to_proto(purpose: StatusPurpose) -> credential_pb::StatusPurpose {
    match purpose {
        StatusPurpose::Revocation => credential_pb::StatusPurpose::Revocation,
        StatusPurpose::Suspension => credential_pb::StatusPurpose::Suspension,
        _ => credential_pb::StatusPurpose::Unspecified,
    }
}

#[cfg(feature = "proto")]
fn status_purpose_from_proto(value: i32) -> Result<StatusPurpose, CredentialError> {
    match credential_pb::StatusPurpose::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::StatusPurpose),
    ))? {
        credential_pb::StatusPurpose::Revocation => Ok(StatusPurpose::Revocation),
        credential_pb::StatusPurpose::Suspension => Ok(StatusPurpose::Suspension),
        credential_pb::StatusPurpose::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::StatusPurpose),
        )),
    }
}

fn identity_proofing_level_to_proto(
    value: IdentityProofingLevel,
) -> audit_pb::IdentityProofingLevel {
    match value {
        IdentityProofingLevel::Unspecified => audit_pb::IdentityProofingLevel::Unspecified,
        IdentityProofingLevel::Baseline => audit_pb::IdentityProofingLevel::Baseline,
        IdentityProofingLevel::Extended => audit_pb::IdentityProofingLevel::Extended,
        IdentityProofingLevel::High => audit_pb::IdentityProofingLevel::High,
        _ => audit_pb::IdentityProofingLevel::Unspecified,
    }
}

#[cfg(feature = "proto")]
fn identity_proofing_level_from_proto(
    value: i32,
) -> Result<IdentityProofingLevel, CredentialError> {
    match audit_pb::IdentityProofingLevel::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
    ))? {
        audit_pb::IdentityProofingLevel::Baseline => Ok(IdentityProofingLevel::Baseline),
        audit_pb::IdentityProofingLevel::Extended => Ok(IdentityProofingLevel::Extended),
        audit_pb::IdentityProofingLevel::High => Ok(IdentityProofingLevel::High),
        audit_pb::IdentityProofingLevel::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
        )),
    }
}

fn qtsp_role_to_proto(value: QtspRole) -> audit_pb::QtspRole {
    match value {
        QtspRole::Unspecified => audit_pb::QtspRole::Unspecified,
        QtspRole::QeaaProvider => audit_pb::QtspRole::QeaaProvider,
        _ => audit_pb::QtspRole::Unspecified,
    }
}

#[cfg(feature = "proto")]
fn qtsp_role_from_proto(value: i32) -> Result<QtspRole, CredentialError> {
    match audit_pb::QtspRole::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
    ))? {
        audit_pb::QtspRole::QeaaProvider => Ok(QtspRole::QeaaProvider),
        audit_pb::QtspRole::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
        )),
    }
}

fn issuer_credential_kind_to_proto(value: IssuerCredentialKind) -> audit_pb::IssuerCredentialKind {
    match value {
        IssuerCredentialKind::Unspecified => audit_pb::IssuerCredentialKind::Unspecified,
        IssuerCredentialKind::X509 => audit_pb::IssuerCredentialKind::X509,
        _ => audit_pb::IssuerCredentialKind::Unspecified,
    }
}

#[cfg(feature = "proto")]
fn issuer_credential_kind_from_proto(value: i32) -> Result<IssuerCredentialKind, CredentialError> {
    match audit_pb::IssuerCredentialKind::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
    ))? {
        audit_pb::IssuerCredentialKind::X509 => Ok(IssuerCredentialKind::X509),
        audit_pb::IssuerCredentialKind::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
        )),
    }
}

fn key_protection_to_proto(value: KeyProtection) -> audit_pb::KeyProtection {
    match value {
        KeyProtection::Unspecified => audit_pb::KeyProtection::Unspecified,
        KeyProtection::Hsm => audit_pb::KeyProtection::Hsm,
        KeyProtection::Qscd => audit_pb::KeyProtection::Qscd,
        _ => audit_pb::KeyProtection::Unspecified,
    }
}

#[cfg(feature = "proto")]
fn key_protection_from_proto(value: i32) -> Result<KeyProtection, CredentialError> {
    match audit_pb::KeyProtection::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
    ))? {
        audit_pb::KeyProtection::Hsm => Ok(KeyProtection::Hsm),
        audit_pb::KeyProtection::Qscd => Ok(KeyProtection::Qscd),
        audit_pb::KeyProtection::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
        )),
    }
}

fn status_method_to_proto(value: StatusMethod) -> audit_pb::StatusMethod {
    match value {
        StatusMethod::Unspecified => audit_pb::StatusMethod::Unspecified,
        StatusMethod::StatusList => audit_pb::StatusMethod::StatusList,
        _ => audit_pb::StatusMethod::Unspecified,
    }
}

#[cfg(feature = "proto")]
fn status_method_from_proto(value: i32) -> Result<StatusMethod, CredentialError> {
    match audit_pb::StatusMethod::from_i32(value).ok_or(CredentialError::Proto(
        CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
    ))? {
        audit_pb::StatusMethod::StatusList => Ok(StatusMethod::StatusList),
        audit_pb::StatusMethod::Unspecified => Err(CredentialError::Proto(
            CredentialProtoReason::InvalidEnum(CredentialProtoField::QeaaEnum),
        )),
    }
}
