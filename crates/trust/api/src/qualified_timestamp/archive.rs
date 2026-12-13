// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_trust_tsl_core::MAX_TSL_XML_BYTES;
use reallyme_crypto::{operations::constant_time::equal, sha2::digest as sha256};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    ArchiveQualifiedTimestamp, ArchivedQualifiedTimestamp, VerifiedTimestampResponse,
};
use reallyme_ssi_proto::GuardedBytes;
use thiserror::Error;

use crate::AuthenticatedTrustedList;

use super::{verify_qualified_timestamp_response, QualifiedTimestampVerificationError};

/// Failure to retain or recheck the evidence for a qualified timestamp.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QualifiedTimestampArchiveError {
    /// The archive omits necessary original verification data.
    #[error("incomplete qualified timestamp archive")]
    MissingInput,
    /// The archived list bytes do not match the independently authenticated list.
    #[error("qualified timestamp archive trusted list mismatch")]
    TrustedListMismatch,
    /// The timestamp could not be verified with the archived evidence.
    #[error(transparent)]
    Verification(#[from] QualifiedTimestampVerificationError),
    /// The archive names trust anchors different from the configured roots.
    #[error("qualified timestamp archive trust anchors mismatch")]
    TrustAnchorsMismatch,
    /// The stored receipt differs from the independently verified result.
    #[error("qualified timestamp archive receipt mismatch")]
    ReceiptMismatch,
}

type Error = QualifiedTimestampArchiveError;

/// Prepare an immutable evidence package for qualified timestamp retention.
///
/// The caller authenticates the historical list using its configured trust
/// policy and stores the resulting protobuf in its archive. The signed list
/// is retained byte for byte so that later readers can authenticate it again.
pub fn archive_qualified_timestamp(
    request: ArchiveQualifiedTimestamp,
    historical_list: &dyn AuthenticatedTrustedList,
) -> Result<ArchivedQualifiedTimestamp, Error> {
    let receipt = verify_archive_material(&request, historical_list)?;
    Ok(ArchivedQualifiedTimestamp::default()
        .with_validation_data(request)
        .with_historical_verification(receipt))
}

/// Recheck an archive using a historical list independently authenticated
/// with the relying party's trusted-list policy. The independently
/// configured archive roots must match the retained roots and their order.
pub fn verify_archived_qualified_timestamp(
    archive: &ArchivedQualifiedTimestamp,
    configured_trust_anchors: &[GuardedBytes],
    historical_list: &dyn AuthenticatedTrustedList,
) -> Result<VerifiedTimestampResponse, Error> {
    let data = archive
        .validation_data
        .as_option()
        .ok_or(Error::MissingInput)?;
    let timestamp = data
        .signed_timestamp
        .as_option()
        .ok_or(Error::MissingInput)?;
    if !timestamp
        .trust_anchor_der
        .iter()
        .eq(configured_trust_anchors)
    {
        return Err(Error::TrustAnchorsMismatch);
    }
    let receipt = verify_archive_material(data, historical_list)?;
    if archive.historical_verification.as_option() != Some(&receipt) {
        return Err(Error::ReceiptMismatch);
    }
    Ok(receipt)
}

fn verify_archive_material(
    data: &ArchiveQualifiedTimestamp,
    historical_list: &dyn AuthenticatedTrustedList,
) -> Result<VerifiedTimestampResponse, Error> {
    let timestamp = data
        .signed_timestamp
        .as_option()
        .ok_or(Error::MissingInput)?;
    require_exact_trusted_list_xml(data.trusted_list_xml_utf8.as_slice(), historical_list)?;
    Ok(verify_qualified_timestamp_response(
        timestamp,
        historical_list,
    )?)
}

pub(super) fn require_exact_trusted_list_xml(
    xml: &[u8],
    trusted_list: &dyn AuthenticatedTrustedList,
) -> Result<(), Error> {
    if xml.is_empty() || xml.len() > MAX_TSL_XML_BYTES {
        return Err(Error::TrustedListMismatch);
    }
    let exact_digest = trusted_list
        .authenticated_document_sha256()
        .ok_or(Error::TrustedListMismatch)?;
    if !equal(sha256(xml).as_bytes(), &exact_digest) {
        return Err(Error::TrustedListMismatch);
    }
    Ok(())
}
