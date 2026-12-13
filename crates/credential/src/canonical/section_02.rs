// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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

fn issuer_credential_to_cbor(
    issuer: &audit::IssuerCredential,
) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "kind".to_owned(),
            CborValue::String(issuer_credential_kind_label(known(issuer.kind)?).to_owned()),
        ),
        (
            "certFingerprintSha256".to_owned(),
            CborValue::Bytes(issuer.cert_fingerprint_sha256.to_vec()),
        ),
        (
            "certChainDer".to_owned(),
            bytes_array_to_cbor(&issuer.cert_chain_der),
        ),
        (
            "trustedListRef".to_owned(),
            CborValue::String(issuer.trusted_list_ref.as_ref().to_owned()),
        ),
        (
            "policyOids".to_owned(),
            string_array_to_cbor(&issuer.policy_oids),
        ),
        (
            "qcstatementsOids".to_owned(),
            string_array_to_cbor(&issuer.qcstatements_oids),
        ),
    ]))
}

fn key_management_to_cbor(keys: &audit::KeyManagement) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "signingKeyId".to_owned(),
            CborValue::String(keys.signing_key_id.as_ref().to_owned()),
        ),
        (
            "protection".to_owned(),
            CborValue::String(key_protection_label(known(keys.protection)?).to_owned()),
        ),
    ]))
}

fn identity_proofing_to_cbor(
    proofing: &audit::IdentityProofing,
) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "standard".to_owned(),
            CborValue::String(proofing.standard.as_ref().to_owned()),
        ),
        (
            "loip".to_owned(),
            CborValue::String(identity_proofing_level_label(known(proofing.loip)?).to_owned()),
        ),
        (
            "evidenceRef".to_owned(),
            CborValue::String(proofing.evidence_ref.as_ref().to_owned()),
        ),
        (
            "evidenceHash".to_owned(),
            CborValue::Bytes(proofing.evidence_hash.to_vec()),
        ),
    ]))
}

fn audit_info_to_cbor(audit: &audit::AuditInfo) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "auditStandard".to_owned(),
            CborValue::String(audit.audit_standard.as_ref().to_owned()),
        ),
        (
            "auditReportRef".to_owned(),
            CborValue::String(audit.audit_report_ref.as_ref().to_owned()),
        ),
        (
            "auditReportHash".to_owned(),
            CborValue::Bytes(audit.audit_report_hash.to_vec()),
        ),
        (
            "periodFromUnix".to_owned(),
            CborValue::Int(i64::try_from(audit.period_from_unix).map_err(|_| {
                CredentialError::Canonical(CredentialCanonicalReason::IntegerOutOfRange)
            })?),
        ),
        (
            "periodToUnix".to_owned(),
            CborValue::Int(i64::try_from(audit.period_to_unix).map_err(|_| {
                CredentialError::Canonical(CredentialCanonicalReason::IntegerOutOfRange)
            })?),
        ),
    ]))
}

fn revocation_policy_to_cbor(
    revocation: &audit::RevocationPolicy,
) -> Result<CborValue, CredentialError> {
    Ok(CborValue::Map(vec![
        (
            "statusMethod".to_owned(),
            CborValue::String(status_method_label(known(revocation.status_method)?).to_owned()),
        ),
        (
            "signingKeyId".to_owned(),
            CborValue::String(revocation.signing_key_id.as_ref().to_owned()),
        ),
        (
            "maxStatusAgeSeconds".to_owned(),
            CborValue::Int(i64::from(revocation.max_status_age_seconds)),
        ),
    ]))
}

fn string_array_to_cbor<'a, T: AsRef<str> + 'a>(
    values: impl IntoIterator<Item = &'a T>,
) -> CborValue {
    CborValue::Array(
        values
            .into_iter()
            .map(|value| CborValue::String(value.as_ref().to_owned()))
            .collect(),
    )
}

fn bytes_array_to_cbor<'a, T: AsRef<[u8]> + 'a>(
    values: impl IntoIterator<Item = &'a T>,
) -> CborValue {
    CborValue::Array(
        values
            .into_iter()
            .map(|value| CborValue::Bytes(value.as_ref().to_vec()))
            .collect(),
    )
}

fn kind_label(kind: pb::CredentialKind) -> Result<&'static str, CredentialError> {
    Ok(match kind {
        pb::CredentialKind::Generic => "generic",
        pb::CredentialKind::Pid => "pid",
        pb::CredentialKind::Eaa => "eaa",
        pb::CredentialKind::Qeaa => "qeaa",
        pb::CredentialKind::Unspecified => return Err(canonical_encoding_error()),
    })
}

fn assurance_label(assurance: pb::AssuranceLevel) -> Result<&'static str, CredentialError> {
    Ok(match assurance {
        pb::AssuranceLevel::Basic => "basic",
        pb::AssuranceLevel::Substantial => "substantial",
        pb::AssuranceLevel::High => "high",
        pb::AssuranceLevel::Unspecified => return Err(canonical_encoding_error()),
    })
}

fn status_purpose_label(purpose: pb::StatusPurpose) -> Result<&'static str, CredentialError> {
    Ok(match purpose {
        pb::StatusPurpose::Revocation => "revocation",
        pb::StatusPurpose::Suspension => "suspension",
        pb::StatusPurpose::Unspecified => return Err(canonical_encoding_error()),
    })
}

fn credential_algorithm_label(algorithm: pb::Algorithm) -> &'static str {
    match algorithm {
        pb::Algorithm::Unspecified => "unspecified",
        pb::Algorithm::Ed25519 => "ed25519",
        pb::Algorithm::X25519 => "x25519",
        pb::Algorithm::P256 => "p-256",
        pb::Algorithm::Secp256k1 => "secp256k1",
        pb::Algorithm::Es256kRecovery => "es256k-recovery",
        pb::Algorithm::MlDsa65 => "ml-dsa-65",
        pb::Algorithm::MlDsa87 => "ml-dsa-87",
        pb::Algorithm::MlKem768 => "ml-kem-768",
        pb::Algorithm::MlKem1024 => "ml-kem-1024",
        pb::Algorithm::MlDsa44 => "ml-dsa-44",
        pb::Algorithm::SlhDsaSha2128s => "slh-dsa-sha2-128s",
        pb::Algorithm::SlhDsaSha2128f => "slh-dsa-sha2-128f",
        pb::Algorithm::SlhDsaSha2192s => "slh-dsa-sha2-192s",
        pb::Algorithm::SlhDsaSha2192f => "slh-dsa-sha2-192f",
        pb::Algorithm::SlhDsaSha2256s => "slh-dsa-sha2-256s",
        pb::Algorithm::SlhDsaSha2256f => "slh-dsa-sha2-256f",
    }
}

fn qtsp_role_label(role: audit::QtspRole) -> &'static str {
    match role {
        audit::QtspRole::Unspecified => "unspecified",
        audit::QtspRole::QeaaProvider => "qeaa-provider",
    }
}

fn issuer_credential_kind_label(kind: audit::IssuerCredentialKind) -> &'static str {
    match kind {
        audit::IssuerCredentialKind::Unspecified => "unspecified",
        audit::IssuerCredentialKind::X509 => "x509",
    }
}

fn key_protection_label(protection: audit::KeyProtection) -> &'static str {
    match protection {
        audit::KeyProtection::Unspecified => "unspecified",
        audit::KeyProtection::Hsm => "hsm",
        audit::KeyProtection::Qscd => "qscd",
    }
}

fn identity_proofing_level_label(level: audit::IdentityProofingLevel) -> &'static str {
    match level {
        audit::IdentityProofingLevel::Unspecified => "unspecified",
        audit::IdentityProofingLevel::Baseline => "baseline",
        audit::IdentityProofingLevel::Extended => "extended",
        audit::IdentityProofingLevel::High => "high",
    }
}

fn status_method_label(method: audit::StatusMethod) -> &'static str {
    match method {
        audit::StatusMethod::Unspecified => "unspecified",
        audit::StatusMethod::StatusList => "status-list",
    }
}

fn canonical_encoding_error() -> CredentialError {
    CredentialError::Canonical(CredentialCanonicalReason::Encoding)
}
