// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_trust_openssl::timestamp::verify_timestamp_response_and_check_status;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    GetQualifiedTimestampStatus, QualifiedTimestampStatusReport, TimestampAuthorityServiceStatus,
};
use thiserror::Error;
use time::OffsetDateTime;

use crate::authorize::qualified_timestamp::authorize_timestamp_signer;
use crate::{AuthenticatedTrustedList, TimestampResponseError, TrustApiError};

use super::{
    authorize_verified_response, require_qualification_inputs, QualifiedTimestampVerificationError,
};

include!("generated/get_status_models_api.rs");

include!("generated/get_status_methods_api.rs");

fn get_qualified_timestamp_status_impl(
    request: &GetQualifiedTimestampStatus,
    historical_list: &dyn AuthenticatedTrustedList,
    current_list: &dyn AuthenticatedTrustedList,
) -> Result<QualifiedTimestampStatusReport, QualifiedTimestampStatusError> {
    get_status_at(
        request,
        historical_list,
        current_list,
        OffsetDateTime::now_utc(),
    )
}

pub(crate) fn get_status_at(
    request: &GetQualifiedTimestampStatus,
    historical_list: &dyn AuthenticatedTrustedList,
    current_list: &dyn AuthenticatedTrustedList,
    observed_at: OffsetDateTime,
) -> Result<QualifiedTimestampStatusReport, QualifiedTimestampStatusError> {
    use TimestampAuthorityServiceStatus as Status;
    let timestamp = request
        .signed_timestamp
        .as_option()
        .ok_or(QualifiedTimestampStatusError::MissingTimestamp)?;
    require_qualification_inputs(timestamp)?;
    let (verified, certificate_status) = verify_timestamp_response_and_check_status(
        timestamp,
        &request.current_certificate_revocation_lists_der,
        observed_at,
    )?;
    let signer = authorize_verified_response(&verified, historical_list, None)?;
    let service_status = match authorize_timestamp_signer(
        &signer,
        observed_at,
        current_list.authenticated_list(),
        None,
    ) {
        Ok(()) => Status::Granted,
        Err(TrustApiError::ServiceNotActive | TrustApiError::ServiceTypeMismatch) => {
            Status::NotGranted
        }
        Err(_) => Status::EvidenceUnavailable,
    };

    Ok(QualifiedTimestampStatusReport::default()
        .with_historical_verification(verified)
        .with_observed_at_unix_seconds(observed_at.unix_timestamp())
        .with_observed_at_nanos(observed_at.nanosecond())
        .with_authority_certificate_status(certificate_status)
        .with_authority_service_status(service_status))
}
