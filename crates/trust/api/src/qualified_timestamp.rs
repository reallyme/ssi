// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::parse_cert_der;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    TimestampResponseProfile, VerifiedTimestampResponse, VerifyTimestampResponse,
};
use thiserror::Error;
use time::OffsetDateTime;

pub use identity_trust_openssl::timestamp::{
    verify_timestamp_response, TimestampResponseError, TimestampResponseReason,
};

use crate::{AuthenticatedTrustedList, TrustApiError};

include!("generated/qualified_timestamp_models_api.rs");

include!("generated/qualified_timestamp_providers_api.rs");

fn verify_qualified_timestamp_response_impl<L: AuthenticatedTrustedList + ?Sized>(
    request: &VerifyTimestampResponse,
    trusted_list: &L,
) -> Result<VerifiedTimestampResponse, QualifiedTimestampVerificationError> {
    verify_with_endpoint(request, trusted_list, None)
}

pub(crate) fn verify_with_endpoint<L: AuthenticatedTrustedList + ?Sized>(
    request: &VerifyTimestampResponse,
    trusted_list: &L,
    endpoint: Option<&str>,
) -> Result<VerifiedTimestampResponse, QualifiedTimestampVerificationError> {
    require_qualification_inputs(request)?;
    let result = verify_timestamp_response(request)?;
    authorize_verified_response(&result, trusted_list, endpoint)?;
    Ok(result)
}

fn require_qualification_inputs(
    request: &VerifyTimestampResponse,
) -> Result<(), QualifiedTimestampVerificationError> {
    use QualifiedTimestampVerificationError as Error;

    if request.profile.as_known() != Some(TimestampResponseProfile::EtsiQualifiedToken) {
        return Err(Error::ProfileRequired);
    }
    if request.certificate_revocation_lists_der.is_empty() {
        return Err(Error::CertificateStatusRequired);
    }

    Ok(())
}

fn authorize_verified_response<L: AuthenticatedTrustedList + ?Sized>(
    result: &VerifiedTimestampResponse,
    trusted_list: &L,
    endpoint: Option<&str>,
) -> Result<envelopes_x509::X509Certificate, QualifiedTimestampVerificationError> {
    use QualifiedTimestampVerificationError as Error;

    let generated_at = OffsetDateTime::from_unix_timestamp(result.generated_at_unix_seconds)
        .and_then(|time| time.replace_nanosecond(result.generated_at_nanos))
        .map_err(|_| Error::SignerEvidence)?;
    let signer = parse_cert_der(result.signer_certificate_der.as_slice())
        .map_err(|_| Error::SignerEvidence)?;
    crate::authorize::qualified_timestamp::authorize_timestamp_signer(
        &signer,
        generated_at,
        trusted_list.authenticated_list(),
        endpoint,
    )?;
    Ok(signer)
}

pub(crate) mod archive;
pub(crate) mod create;
pub(crate) mod get_status;
mod map_error_to_proto;
pub(crate) mod renew;
pub use archive::{
    archive_qualified_timestamp, verify_archived_qualified_timestamp,
    QualifiedTimestampArchiveError,
};
pub use create::{create_qualified_timestamp, QualifiedTimestampCreationError};
pub use get_status::{get_qualified_timestamp_status, QualifiedTimestampStatusError};

#[path = "qualified_signature.rs"]
pub mod qualified_signature;
pub use renew::{
    renew_qualified_timestamp, verify_qualified_timestamp_renewal, QualifiedTimestampRenewalError,
    QualifiedTimestampRenewalTrust,
};
