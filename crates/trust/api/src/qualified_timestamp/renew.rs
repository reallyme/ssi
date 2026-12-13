// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use envelopes_x509::parse_cert_der;
use identity_trust_openssl::timestamp::{
    check_timestamp_evidence_bounds, timestamp_request_matches_sha256,
};
use reallyme_crypto::{
    csprng::SecureRandom, operations::constant_time::equal, sha2::digest as sha256,
};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    ArchiveQualifiedTimestamp, ArchivedQualifiedTimestamp, BuildTimestampRequest,
    CreateQualifiedTimestamp, GetQualifiedTimestampStatus, RenewQualifiedTimestamp,
    RenewedQualifiedTimestamp, TimestampAuthorityCertificateStatus, TimestampImprintAlgorithm,
    TimestampResponseProfile, VerifiedTimestampResponse, VerifyTimestampResponse,
};
use reallyme_ssi_proto::GuardedBytes;
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::{AuthenticatedTrustedList, TimestampResponseError};

use super::{
    archive::require_exact_trusted_list_xml,
    archive_qualified_timestamp,
    create::{post_timestamp, request_timestamp},
    get_status::get_status_at,
    verify_archived_qualified_timestamp, QualifiedTimestampArchiveError,
    QualifiedTimestampCreationError, QualifiedTimestampStatusError,
};

/// The independently authenticated trust configuration for timestamp renewal.
pub struct QualifiedTimestampRenewalTrust<'a> {
    /// Expected roots for the prior archive.
    pub previous_trust_anchors: &'a [GuardedBytes],
    /// Verified historical trusted list for the prior timestamp.
    pub previous_trusted_list: &'a dyn AuthenticatedTrustedList,
    /// Verified current list authorizing the newly selected service.
    pub renewal_trusted_list: &'a dyn AuthenticatedTrustedList,
}

/// Failure to timestamp an independently verified prior archive.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QualifiedTimestampRenewalError {
    /// The prior archive or the configured renewal authority is missing.
    #[error("incomplete qualified timestamp renewal")]
    MissingInput,
    /// The prior archive or replacement evidence could not be verified.
    #[error(transparent)]
    Archive(#[from] QualifiedTimestampArchiveError),
    /// The request or configured certificate evidence is malformed or oversized.
    #[error(transparent)]
    Timestamp(#[from] TimestampResponseError),
    /// The signed query did not commit to the supplied prior archive.
    #[error("qualified timestamp renewal commitment mismatch")]
    Commitment,
    /// A check of the prior signer path failed.
    #[error(transparent)]
    Status(#[from] QualifiedTimestampStatusError),
    /// A fresh complete CRL check did not establish the prior path's status.
    #[error("current status of prior timestamp authority does not permit renewal")]
    PriorAuthorityStatus,
    /// The qualified renewal query or reply could not be authenticated.
    #[error(transparent)]
    Create(#[from] QualifiedTimestampCreationError),
    /// The new proof does not follow the prior proof or extend its signing-key lifetime.
    #[error("invalid qualified timestamp renewal succession")]
    Succession,
}

type Error = QualifiedTimestampRenewalError;

/// Obtain a new qualified timestamp over an existing SSI archive.
///
/// The previous evidence remains immutable. The newly qualified authority must
/// use a different signing key with a certificate that extends beyond the
/// prior certificate's validity. This operation preserves the SSI archive
/// encoding and uses the same qualified RFC 3161 HTTPS transport as creation.
pub fn renew_qualified_timestamp(
    request: &RenewQualifiedTimestamp,
    trust: &QualifiedTimestampRenewalTrust<'_>,
    random: &mut dyn SecureRandom,
) -> Result<RenewedQualifiedTimestamp, Error> {
    renew_at(
        request,
        trust,
        random,
        OffsetDateTime::now_utc(),
        post_timestamp,
    )
}

pub(crate) fn renew_at(
    request: &RenewQualifiedTimestamp,
    trust: &QualifiedTimestampRenewalTrust<'_>,
    random: &mut dyn SecureRandom,
    now: OffsetDateTime,
    submit: impl FnOnce(&str, &[u8]) -> Result<Zeroizing<Vec<u8>>, QualifiedTimestampCreationError>,
) -> Result<RenewedQualifiedTimestamp, Error> {
    let previous = request.previous.as_option().ok_or(Error::MissingInput)?;
    let authority = request
        .renewal_authority
        .as_option()
        .ok_or(Error::MissingInput)?;
    let previous_receipt = verify_archived_qualified_timestamp(
        previous,
        trust.previous_trust_anchors,
        trust.previous_trusted_list,
    )?;
    require_exact_trusted_list_xml(
        authority.trusted_list_xml_utf8.as_slice(),
        trust.renewal_trusted_list,
    )?;

    let previous_timestamp = previous
        .validation_data
        .as_option()
        .and_then(|data| data.signed_timestamp.as_option())
        .ok_or(Error::MissingInput)?;
    check_timestamp_evidence_bounds(
        &previous_timestamp.trust_anchor_der,
        &request.previous_current_certificate_revocation_lists_der,
    )?;
    check_timestamp_evidence_bounds(
        &authority.trust_anchor_der,
        &authority.certificate_revocation_lists_der,
    )?;
    let prior_query = GetQualifiedTimestampStatus::default()
        .with_signed_timestamp(previous_timestamp.clone())
        .with_current_certificate_revocation_lists_der(
            request
                .previous_current_certificate_revocation_lists_der
                .clone(),
        );
    require_current_path_status(&prior_query, trust, now)?;

    let encoded_archive = Zeroizing::new(previous.encode_to_vec());
    let digest = sha256(encoded_archive.as_slice());
    let imprint = BuildTimestampRequest::default()
        .with_imprint_algorithm(TimestampImprintAlgorithm::Sha256)
        .with_message_imprint(digest.as_bytes().to_vec())
        .with_policy_oid(authority.policy_oid.clone());
    let creation = CreateQualifiedTimestamp::default()
        .with_authority_endpoint(authority.authority_endpoint.clone())
        .with_imprint(imprint)
        .with_trust_anchor_der(authority.trust_anchor_der.clone())
        .with_certificate_revocation_lists_der(authority.certificate_revocation_lists_der.clone());
    let mut created =
        request_timestamp(&creation, trust.renewal_trusted_list, random, now, submit)?;
    let new_receipt = created.verification.as_option().ok_or(Error::Succession)?;
    let issued_at = qualify_successor(&previous_receipt, new_receipt)?;
    // A reply may arrive at the end of an issuer's freshness interval.
    // Reassess the prior path at the later of observation and the signed time.
    if issued_at > now {
        require_current_path_status(&prior_query, trust, issued_at)?;
    }
    let historical_data = VerifyTimestampResponse::default()
        .with_request_der(core::mem::take(&mut created.request_der))
        .with_response_der(core::mem::take(&mut created.response_der))
        .with_profile(TimestampResponseProfile::EtsiQualifiedToken)
        .with_not_before_unix_seconds(issued_at.unix_timestamp())
        .with_not_after_unix_seconds(issued_at.unix_timestamp())
        .with_trust_anchor_der(authority.trust_anchor_der.clone())
        .with_certificate_revocation_lists_der(authority.certificate_revocation_lists_der.clone());
    let renewal = archive_qualified_timestamp(
        ArchiveQualifiedTimestamp::default()
            .with_signed_timestamp(historical_data)
            .with_trusted_list_xml_utf8(authority.trusted_list_xml_utf8.clone()),
        trust.renewal_trusted_list,
    )?;
    Ok(RenewedQualifiedTimestamp::default()
        .with_previous_archive_sha256(digest.as_bytes().to_vec())
        .with_renewal(renewal))
}

/// Verify the signed link from a qualified renewal to its exact prior archive.
///
/// Both archives are independently verified with the relying party's configured
/// roots and authenticated historical lists before checking the signed imprint.
pub fn verify_qualified_timestamp_renewal(
    previous: &ArchivedQualifiedTimestamp,
    renewed: &RenewedQualifiedTimestamp,
    successor_trust_anchors: &[GuardedBytes],
    trust: &QualifiedTimestampRenewalTrust<'_>,
) -> Result<(), Error> {
    let archived = renewed.renewal.as_option().ok_or(Error::MissingInput)?;
    let request = archived
        .validation_data
        .as_option()
        .and_then(|data| data.signed_timestamp.as_option())
        .ok_or(Error::MissingInput)?;
    let previous_receipt = verify_archived_qualified_timestamp(
        previous,
        trust.previous_trust_anchors,
        trust.previous_trusted_list,
    )?;
    let renewed_receipt = verify_archived_qualified_timestamp(
        archived,
        successor_trust_anchors,
        trust.renewal_trusted_list,
    )?;
    let encoded_archive = Zeroizing::new(previous.encode_to_vec());
    let digest = sha256(encoded_archive.as_slice());
    if !equal(
        digest.as_bytes(),
        renewed.previous_archive_sha256.as_slice(),
    ) || !timestamp_request_matches_sha256(request.request_der.as_slice(), digest.as_bytes())?
    {
        return Err(Error::Commitment);
    }
    qualify_successor(&previous_receipt, &renewed_receipt)?;
    Ok(())
}

fn require_current_path_status(
    request: &GetQualifiedTimestampStatus,
    trust: &QualifiedTimestampRenewalTrust<'_>,
    at: OffsetDateTime,
) -> Result<(), Error> {
    let status = get_status_at(
        request,
        trust.previous_trusted_list,
        trust.renewal_trusted_list,
        at,
    )?;
    if status.authority_certificate_status.as_known()
        == Some(TimestampAuthorityCertificateStatus::Good)
    {
        Ok(())
    } else {
        Err(Error::PriorAuthorityStatus)
    }
}

fn qualify_successor(
    previous: &VerifiedTimestampResponse,
    successor: &VerifiedTimestampResponse,
) -> Result<OffsetDateTime, Error> {
    let previous_at = signed_time(previous)?;
    let successor_at = signed_time(successor)?;
    let prior = parse_cert_der(previous.signer_certificate_der.as_slice())
        .map_err(|_| Error::Succession)?;
    let next = parse_cert_der(successor.signer_certificate_der.as_slice())
        .map_err(|_| Error::Succession)?;
    if successor_at <= previous_at
        || successor_at >= prior.not_after
        || next.not_after <= prior.not_after
        || equal(&next.spki_der, &prior.spki_der)
    {
        return Err(Error::Succession);
    }
    Ok(successor_at)
}

fn signed_time(receipt: &VerifiedTimestampResponse) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::from_unix_timestamp(receipt.generated_at_unix_seconds)
        .and_then(|time| time.replace_nanosecond(receipt.generated_at_nanos))
        .map_err(|_| Error::Succession)
}
