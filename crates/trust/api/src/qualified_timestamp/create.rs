// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::num::NonZeroU16;
use std::io::Read;
use std::time::Duration;

use identity_trust_openssl::timestamp::check_timestamp_evidence_bounds;
use iri_string::types::UriStr;
use reallyme_crypto::csprng::SecureRandom;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    CreateQualifiedTimestamp, CreatedQualifiedTimestamp, TimestampResponseProfile,
    VerifyTimestampResponse,
};
use thiserror::Error;
use time::OffsetDateTime;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

use crate::authorize::qualified_timestamp::authorize_timestamp_endpoint;
use crate::timestamp_request::{build_timestamp_request, TimestampRequestError};
use crate::{AuthenticatedTrustedList, TrustApiError};

use super::{verify_with_endpoint, QualifiedTimestampVerificationError};

const MAX_ENDPOINT_BYTES: usize = 2_048;
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TIMESTAMP_SKEW_SECONDS: i64 = 30;
const TIMESTAMP_QUERY: &str = "application/timestamp-query";
const TIMESTAMP_REPLY: &str = "application/timestamp-reply";

/// Stable failures requesting a qualified timestamp from a configured authority.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QualifiedTimestampCreationError {
    /// The request omitted the payload or verification material.
    #[error("missing qualified timestamp input")]
    MissingInput,
    /// The supplied endpoint is not a valid HTTPS service URI.
    #[error("invalid qualified timestamp authority endpoint")]
    InvalidEndpoint,
    /// The authenticated list has no active qualified service for that endpoint.
    #[error(transparent)]
    Authority(#[from] TrustApiError),
    /// The request's timestamp or allowed response window is invalid.
    #[error("invalid qualified timestamp evaluation time")]
    InvalidTime,
    /// The imprint or local randomness could not produce a request.
    #[error(transparent)]
    Request(#[from] TimestampRequestError),
    /// The HTTPS exchange did not complete.
    #[error("qualified timestamp HTTPS request failed")]
    Transport,
    /// The service did not return an HTTP 200 RFC 3161 reply.
    #[error("invalid qualified timestamp HTTP response")]
    HttpResponse,
    /// A response could not fit within the protocol input budget.
    #[error("qualified timestamp response size limit exceeded")]
    ResponseTooLarge,
    /// The reply could not be verified against the request and trusted service.
    #[error(transparent)]
    Verification(#[from] QualifiedTimestampVerificationError),
}

type Error = QualifiedTimestampCreationError;

/// Request a qualified timestamp over HTTPS from a service listed in the trusted list.
///
/// The authority receives the SHA-2 imprint and a fresh nonce. The result
/// retains the exact DER and is returned only after the signature, request
/// binding, certificate status, and trusted-list service have been verified.
pub fn create_qualified_timestamp<L: AuthenticatedTrustedList + ?Sized>(
    request: &CreateQualifiedTimestamp,
    trusted_list: &L,
    random: &mut dyn SecureRandom,
) -> Result<CreatedQualifiedTimestamp, QualifiedTimestampCreationError> {
    request_timestamp(
        request,
        trusted_list,
        random,
        OffsetDateTime::now_utc(),
        post_timestamp,
    )
}

pub(crate) fn request_timestamp<L: AuthenticatedTrustedList + ?Sized>(
    request: &CreateQualifiedTimestamp,
    trusted_list: &L,
    random: &mut dyn SecureRandom,
    now: OffsetDateTime,
    submit: impl FnOnce(&str, &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>,
) -> Result<CreatedQualifiedTimestamp, Error> {
    let imprint = request.imprint.as_option().ok_or(Error::MissingInput)?;
    if request.trust_anchor_der.is_empty() || request.certificate_revocation_lists_der.is_empty() {
        return Err(Error::MissingInput);
    }
    check_timestamp_evidence_bounds(
        &request.trust_anchor_der,
        &request.certificate_revocation_lists_der,
    )
    .map_err(QualifiedTimestampVerificationError::Timestamp)?;
    let endpoint = request.authority_endpoint.as_ref();
    validate_endpoint(endpoint)?;
    authorize_timestamp_endpoint(endpoint, now, trusted_list.authenticated_list())?;
    let before = now
        .unix_timestamp()
        .checked_sub(MAX_TIMESTAMP_SKEW_SECONDS)
        .ok_or(Error::InvalidTime)?;
    let after = now
        .unix_timestamp()
        .checked_add(MAX_TIMESTAMP_SKEW_SECONDS)
        .ok_or(Error::InvalidTime)?;
    let query = build_timestamp_request(imprint, random)?;
    let mut response = submit(endpoint, query.request_der.as_slice())?;
    let mut verification = VerifyTimestampResponse::default()
        .with_profile(TimestampResponseProfile::EtsiQualifiedToken)
        .with_not_before_unix_seconds(before)
        .with_not_after_unix_seconds(after)
        .with_request_der(query.request_der.clone())
        .with_response_der(core::mem::take(&mut *response))
        .with_trust_anchor_der(request.trust_anchor_der.clone())
        .with_certificate_revocation_lists_der(request.certificate_revocation_lists_der.clone());
    let result = verify_with_endpoint(&verification, trusted_list, Some(endpoint))?;
    Ok(CreatedQualifiedTimestamp::default()
        .with_request_der(core::mem::take(&mut verification.request_der))
        .with_response_der(core::mem::take(&mut verification.response_der))
        .with_verification(result))
}

fn validate_endpoint(endpoint: &str) -> Result<(), Error> {
    if endpoint.is_empty()
        || endpoint.len() > MAX_ENDPOINT_BYTES
        || endpoint.as_bytes().contains(&b'\\')
        || endpoint
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(Error::InvalidEndpoint);
    }
    let parsed = UriStr::new(endpoint).map_err(|_| Error::InvalidEndpoint)?;
    let authority = parsed
        .authority_components()
        .ok_or(Error::InvalidEndpoint)?;
    if !parsed.scheme_str().eq_ignore_ascii_case("https")
        || authority.host().is_empty()
        || authority.userinfo().is_some()
        || parsed.fragment_str().is_some()
        || authority
            .port()
            .is_some_and(|port| port.parse::<NonZeroU16>().is_err())
    {
        return Err(Error::InvalidEndpoint);
    }
    Ok(())
}

pub(super) fn post_timestamp(
    endpoint: &str,
    request_der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .tls_config(tls)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(REQUEST_TIMEOUT))
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut reply = agent
        .post(endpoint)
        .header("Content-Type", TIMESTAMP_QUERY)
        .header("Accept", TIMESTAMP_REPLY)
        .send(request_der)
        .map_err(|_| Error::Transport)?;
    let mut types = reply.headers().get_all("Content-Type").iter();
    let media_type = types
        .next()
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if reply.status().as_u16() != 200
        || !media_type.eq_ignore_ascii_case(TIMESTAMP_REPLY)
        || types.next().is_some()
    {
        return Err(Error::HttpResponse);
    }
    let buffer_size = MAX_RESPONSE_BYTES
        .checked_add(1)
        .ok_or(Error::ResponseTooLarge)?;
    let limit = u64::try_from(buffer_size).map_err(|_| Error::ResponseTooLarge)?;
    let mut input = reply.body_mut().as_reader().take(limit);
    let mut response = Zeroizing::new(Vec::with_capacity(buffer_size));
    input
        .read_to_end(&mut response)
        .map_err(|_| Error::Transport)?;
    if response.len() > MAX_RESPONSE_BYTES {
        return Err(Error::ResponseTooLarge);
    }
    Ok(response)
}
