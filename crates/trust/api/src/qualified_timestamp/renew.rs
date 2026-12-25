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

include!("generated/renew_domain_api.rs");

include!("generated/renew_models_api.rs");

type Error = QualifiedTimestampRenewalError;

include!("generated/renew_methods_api.rs");

fn renew_qualified_timestamp_impl(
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

include!("generated/renew_operations_api.rs");

fn verify_qualified_timestamp_renewal_impl(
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
