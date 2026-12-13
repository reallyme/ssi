// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use openssl::x509::{X509StoreContext, X509};
use openssl_sys::{
    X509_V_ERR_CERT_HAS_EXPIRED, X509_V_ERR_CERT_NOT_YET_VALID, X509_V_ERR_CERT_REVOKED,
};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    TimestampAuthorityCertificateStatus as Status, VerifiedTimestampResponse,
    VerifyTimestampResponse,
};
use reallyme_ssi_proto::GuardedBytes;
use time::OffsetDateTime;

use super::{
    check_timestamp_evidence_bounds, configure_store, verify_signed_response, Reason, Result,
};

/// Authenticate an RFC 3161 response at its signed generation time, then
/// check its signer path using a separate set of CRLs at the observation time.
///
/// The reported revocation outcome applies to the authority certificate and
/// does not decide which earlier RFC 3161 timestamps may remain valid.
pub fn verify_timestamp_response_and_check_status(
    request: &VerifyTimestampResponse,
    current_crls: &[GuardedBytes],
    observed_at: OffsetDateTime,
) -> Result<(VerifiedTimestampResponse, Status)> {
    check_timestamp_evidence_bounds(&request.trust_anchor_der, current_crls)?;
    let (receipt, response) = verify_signed_response(request)?;
    let generated_at = OffsetDateTime::from_unix_timestamp(receipt.generated_at_unix_seconds)
        .and_then(|time| time.replace_nanosecond(receipt.generated_at_nanos))
        .map_err(|_| Reason::InvalidGenerationTime)?;
    if observed_at < generated_at {
        return Err(Reason::InvalidGenerationTime.into());
    }

    if current_crls.is_empty() {
        return Ok((receipt, Status::EvidenceUnavailable));
    }
    let store = configure_store(&request.trust_anchor_der, current_crls, observed_at)?;
    let signer = X509::from_der(receipt.signer_certificate_der.as_slice())
        .map_err(|_| Reason::InvalidResponse)?;
    let certificates = response.embedded_certificates()?;
    let mut context = X509StoreContext::new().map_err(|_| Reason::BackendUnavailable)?;
    let status = context
        .init(&store, &signer, certificates, |context| {
            if context.verify_cert()? {
                return Ok(Status::Good);
            }
            Ok(match context.error().as_raw() {
                X509_V_ERR_CERT_REVOKED => Status::Revoked,
                X509_V_ERR_CERT_NOT_YET_VALID | X509_V_ERR_CERT_HAS_EXPIRED => {
                    Status::OutsideValidity
                }
                _ => Status::EvidenceUnavailable,
            })
        })
        .map_err(|_| Reason::BackendUnavailable)?;
    Ok((receipt, status))
}
