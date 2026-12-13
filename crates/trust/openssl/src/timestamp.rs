// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::{parse_cert_der, MAX_X509_CERTIFICATE_DER_BYTES};
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509Crl, X509PurposeId, X509};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    TimestampResponseProfile, VerifiedTimestampResponse, VerifyTimestampResponse,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::GuardedBytes;
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::Zeroizing;

mod check_authority_status;
mod generation_time;
mod native_timestamp;
pub use check_authority_status::verify_timestamp_response_and_check_status;

use native_timestamp::{add_complete_crl, ParsedRequest, ParsedResponse};

const MAX_REQUEST_BYTES: usize = 192;
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_TRUST_ROOTS: usize = 16;
const MAX_INTERMEDIATES: i32 = 8;
const MIN_OPENSSL_SECURITY_LEVEL: i32 = 2;
const MAX_TIMESTAMP_CRLS: usize = 16;
const MAX_CRL_DER_BYTES: usize = 1024 * 1024;
const MAX_REVOCATION_EVIDENCE_BYTES: usize = 4 * MAX_CRL_DER_BYTES;

/// Stable RFC 3161 response verification failures.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum TimestampResponseReason {
    /// The request, response, or trust-anchor set exceeds its admitted bound.
    ResourceLimit,
    /// The query is malformed or is outside the SHA-2 request profile.
    InvalidRequest,
    /// The reply is malformed or has no timestamp token.
    InvalidResponse,
    /// The requested verification profile is not supported.
    UnsupportedProfile,
    /// The signed response lacks the required qualified-token declaration,
    /// accuracy, or extension policy.
    InvalidQualifiedProfile,
    /// The signed time is malformed or outside the caller's acceptance window.
    InvalidGenerationTime,
    /// A certificate is malformed or cannot be configured as a trust anchor.
    InvalidTrustAnchor,
    /// A supplied certificate revocation list is invalid or incomplete.
    InvalidRevocationList,
    /// The native verification context could not be initialized.
    BackendUnavailable,
    /// The timestamp did not satisfy the signature, path, or request binding.
    VerificationFailed,
}

/// Error validating an RFC 3161 timestamp reply.
#[derive(Debug, Clone, Copy, Eq, Error, PartialEq)]
#[error("timestamp response verification failed ({reason:?})")]
pub struct TimestampResponseError {
    /// Stable failure class without backend diagnostics or submitted data.
    pub reason: TimestampResponseReason,
}

impl From<TimestampResponseReason> for TimestampResponseError {
    fn from(reason: TimestampResponseReason) -> Self {
        Self { reason }
    }
}

impl From<TimestampResponseError> for IdentityCoreErrorReason {
    fn from(error: TimestampResponseError) -> Self {
        match error.reason {
            TimestampResponseReason::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            TimestampResponseReason::InvalidRequest | TimestampResponseReason::InvalidResponse => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
            }
            TimestampResponseReason::UnsupportedProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT
            }
            TimestampResponseReason::InvalidQualifiedProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_NOT_SATISFIED
            }
            TimestampResponseReason::InvalidGenerationTime => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_INVALID_TIME
            }
            TimestampResponseReason::InvalidTrustAnchor => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_FACADE_INVALID_CERTIFICATE
            }
            TimestampResponseReason::InvalidRevocationList => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_FAILURE_REASON_STATUS_MALFORMED
            }
            TimestampResponseReason::BackendUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            TimestampResponseReason::VerificationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
        }
    }
}

type Result<T> = core::result::Result<T, TimestampResponseError>;

use TimestampResponseReason as Reason;

/// Verifies an RFC 3161 response against the exact request and configured CA roots.
///
/// OpenSSL checks the signed content and ESS signer binding, timestamp signer
/// certificate purpose, message imprint, policy, nonce, and TSA name when
/// present. The path is evaluated at the token's signed generation time.
/// The ETSI profile additionally checks the token's signed declaration and
/// declared clock accuracy. When supplied, complete CRLs must cover the
/// non-anchor path at generation time. Qualified service authorization
/// requires an independently authenticated trusted list.
pub fn verify_timestamp_response(
    request: &VerifyTimestampResponse,
) -> Result<VerifiedTimestampResponse> {
    verify_signed_response(request).map(|(receipt, _)| receipt)
}

fn verify_signed_response(
    request: &VerifyTimestampResponse,
) -> Result<(VerifiedTimestampResponse, ParsedResponse)> {
    if request.request_der.len() > MAX_REQUEST_BYTES
        || request.response_der.len() > MAX_RESPONSE_BYTES
    {
        return Err(Reason::ResourceLimit.into());
    }
    check_timestamp_evidence_bounds(
        &request.trust_anchor_der,
        &request.certificate_revocation_lists_der,
    )?;
    if request.trust_anchor_der.is_empty() {
        return Err(Reason::InvalidTrustAnchor.into());
    }
    let qualified = match request.profile.as_known() {
        Some(TimestampResponseProfile::Unspecified | TimestampResponseProfile::Rfc3161) => false,
        Some(TimestampResponseProfile::EtsiQualifiedToken) => true,
        None => return Err(Reason::UnsupportedProfile.into()),
    };
    let not_before = request
        .not_before_unix_seconds
        .ok_or(Reason::InvalidGenerationTime)?;
    let not_after = request
        .not_after_unix_seconds
        .ok_or(Reason::InvalidGenerationTime)?;
    if not_before > not_after {
        return Err(Reason::InvalidGenerationTime.into());
    }

    openssl::init();
    let query = ParsedRequest::decode(request.request_der.as_slice())?;
    let response = ParsedResponse::decode(request.response_der.as_slice())?;
    let generated_at = response.generation_time()?;
    if !(not_before..=not_after).contains(&generated_at.unix_timestamp()) {
        return Err(Reason::InvalidGenerationTime.into());
    }
    let roots = configure_store(
        &request.trust_anchor_der,
        &request.certificate_revocation_lists_der,
        generated_at,
    )?;
    let mut signer_der = response.verify(&query, roots)?;

    let mut receipt = VerifiedTimestampResponse::default()
        .with_generated_at_unix_seconds(generated_at.unix_timestamp())
        .with_generated_at_nanos(generated_at.nanosecond())
        .with_signer_certificate_der(core::mem::take(&mut *signer_der));
    if qualified {
        receipt = receipt.with_declared_accuracy_micros(response.qualified_accuracy_micros()?);
    }
    Ok((receipt, response))
}

/// Check that a supported RFC 3161 query commits to an exact SHA-256 imprint.
pub fn timestamp_request_matches_sha256(
    request_der: &[u8],
    expected_digest: &[u8; 32],
) -> Result<bool> {
    if request_der.len() > MAX_REQUEST_BYTES {
        return Err(Reason::ResourceLimit.into());
    }
    openssl::init();
    ParsedRequest::decode(request_der)?.matches_sha256(expected_digest)
}

/// Check the input budgets for timestamp trust anchors and complete CRLs.
pub fn check_timestamp_evidence_bounds(
    anchors: &[GuardedBytes],
    crls: &[GuardedBytes],
) -> core::result::Result<(), TimestampResponseError> {
    if anchors.len() > MAX_TRUST_ROOTS
        || crls.len() > MAX_TIMESTAMP_CRLS
        || anchors
            .iter()
            .any(|anchor| anchor.len() > MAX_X509_CERTIFICATE_DER_BYTES)
    {
        return Err(Reason::ResourceLimit.into());
    }
    let mut total = 0usize;
    for crl in crls {
        total = total.checked_add(crl.len()).ok_or(Reason::ResourceLimit)?;
        if crl.len() > MAX_CRL_DER_BYTES || total > MAX_REVOCATION_EVIDENCE_BYTES {
            return Err(Reason::ResourceLimit.into());
        }
    }
    Ok(())
}

fn configure_store(
    trust_anchors: &[GuardedBytes],
    crls: &[GuardedBytes],
    at: OffsetDateTime,
) -> Result<X509Store> {
    let mut builder = X509StoreBuilder::new().map_err(|_| Reason::BackendUnavailable)?;
    let mut params = X509VerifyParam::new().map_err(|_| Reason::BackendUnavailable)?;
    let mut flags = X509VerifyFlags::X509_STRICT;
    if !crls.is_empty() {
        flags |= X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL;
        for der in crls {
            let crl =
                X509Crl::from_der(der.as_slice()).map_err(|_| Reason::InvalidRevocationList)?;
            let canonical =
                Zeroizing::new(crl.to_der().map_err(|_| Reason::InvalidRevocationList)?);
            if canonical.as_slice() != der.as_slice() {
                return Err(Reason::InvalidRevocationList.into());
            }
            add_complete_crl(&mut builder, &crl)?;
        }
    }
    params
        .set_flags(flags)
        .map_err(|_| Reason::BackendUnavailable)?;
    params
        .set_purpose(X509PurposeId::TIMESTAMP_SIGN)
        .map_err(|_| Reason::BackendUnavailable)?;
    params.set_auth_level(MIN_OPENSSL_SECURITY_LEVEL);
    params.set_depth(MAX_INTERMEDIATES);
    // OpenSSL uses the platform's time_t, which need not be i64.
    #[allow(clippy::useless_conversion)]
    let native_seconds = at
        .unix_timestamp()
        .try_into()
        .map_err(|_| Reason::InvalidGenerationTime)?;
    params.set_time(native_seconds);
    builder
        .set_param(&params)
        .map_err(|_| Reason::BackendUnavailable)?;

    for der in trust_anchors {
        let anchor = parse_cert_der(der.as_slice()).map_err(|_| Reason::InvalidTrustAnchor)?;
        if !anchor
            .basic_constraints
            .as_ref()
            .is_some_and(|constraints| constraints.ca)
        {
            return Err(Reason::InvalidTrustAnchor.into());
        }
        let certificate = X509::from_der(der.as_slice()).map_err(|_| Reason::InvalidTrustAnchor)?;
        let canonical = Zeroizing::new(
            certificate
                .to_der()
                .map_err(|_| Reason::InvalidTrustAnchor)?,
        );
        if canonical.as_slice() != der.as_slice() {
            return Err(Reason::InvalidTrustAnchor.into());
        }
        builder
            .add_cert(certificate)
            .map_err(|_| Reason::InvalidTrustAnchor)?;
    }
    Ok(builder.build())
}
