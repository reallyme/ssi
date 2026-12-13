// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    GetQualifiedTimestampStatus, QualifiedTimestampStatusReport,
    TimestampAuthorityCertificateStatus as CertificateStatus,
    TimestampAuthorityServiceStatus as ServiceStatus,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::qualified_timestamp::get_status::get_status_at;
use crate::{QualifiedTimestampStatusError, TimestampResponseReason};

use super::{
    bytes_to_base64, list, request, GEN_TIME, GOOD, GRANTED, QUALIFIED_TYPE, REVOKED, SIGNER,
};

fn observed_at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(GEN_TIME)
        .unwrap()
        .checked_add(Duration::seconds(1))
        .unwrap()
}

#[test]
fn qualified_timestamp_status_distinguishes_current_revocation_and_qualification() {
    let certificate = bytes_to_base64(SIGNER);
    let historical = list(&certificate, QUALIFIED_TYPE, GRANTED);
    let withdrawn = list(&certificate, QUALIFIED_TYPE, "withdrawn");
    let query = GetQualifiedTimestampStatus::default()
        .with_signed_timestamp(request())
        .with_current_certificate_revocation_lists_der(vec![GOOD.to_vec().into()]);
    let good = get_status_at(&query, &historical, &historical, observed_at()).unwrap();
    assert_eq!(
        good.authority_certificate_status.as_known(),
        Some(CertificateStatus::Good)
    );
    assert_eq!(
        good.authority_service_status.as_known(),
        Some(ServiceStatus::Granted)
    );
    let revoked = get_status_at(
        &query.with_current_certificate_revocation_lists_der(vec![REVOKED.to_vec().into()]),
        &historical,
        &withdrawn,
        observed_at(),
    )
    .unwrap();
    assert_eq!(
        revoked.authority_certificate_status.as_known(),
        Some(CertificateStatus::Revoked)
    );
    assert_eq!(
        revoked.authority_service_status.as_known(),
        Some(ServiceStatus::NotGranted)
    );
    assert_eq!(
        revoked.historical_verification,
        good.historical_verification
    );
}

#[test]
fn qualified_timestamp_status_rejects_unverified_history_and_marks_stale_evidence_unavailable() {
    let historical = list(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let revoked_at_issuance =
        request().with_certificate_revocation_lists_der(vec![REVOKED.to_vec().into()]);
    let query = GetQualifiedTimestampStatus::default().with_signed_timestamp(revoked_at_issuance);
    assert!(matches!(
        get_status_at(&query, &historical, &historical, observed_at()),
        Err(QualifiedTimestampStatusError::Timestamp(error))
            if error.reason == TimestampResponseReason::VerificationFailed
    ));
    let query = query.with_signed_timestamp(request());
    assert!(matches!(
        get_status_at(&query, &historical, &historical,
            OffsetDateTime::from_unix_timestamp(GEN_TIME).unwrap()),
        Err(QualifiedTimestampStatusError::Timestamp(error))
            if error.reason == TimestampResponseReason::InvalidGenerationTime
    ));
    let after_expiry = observed_at().checked_add(Duration::days(40)).unwrap();
    let stale = get_status_at(
        &query.with_current_certificate_revocation_lists_der(vec![GOOD.to_vec().into()]),
        &historical,
        &historical,
        after_expiry,
    )
    .unwrap();
    assert_eq!(
        stale.authority_certificate_status.as_known(),
        Some(CertificateStatus::EvidenceUnavailable)
    );
    assert_eq!(
        stale.authority_service_status.as_known(),
        Some(ServiceStatus::EvidenceUnavailable)
    );
}

#[test]
fn qualified_timestamp_status_round_trips_generated_contract() {
    let query = GetQualifiedTimestampStatus::default().with_signed_timestamp(request());
    let query_wire = Zeroizing::new(query.encode_to_vec());
    let round_trip = GetQualifiedTimestampStatus::decode(&mut query_wire.as_slice()).unwrap();
    let historical = list(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let report = get_status_at(&round_trip, &historical, &historical, observed_at()).unwrap();
    let report_wire = Zeroizing::new(report.encode_to_vec());
    assert_eq!(
        QualifiedTimestampStatusReport::decode(&mut report_wire.as_slice()).unwrap(),
        report,
    );
    assert_eq!(
        report.authority_certificate_status.as_known(),
        Some(CertificateStatus::EvidenceUnavailable)
    );
}
