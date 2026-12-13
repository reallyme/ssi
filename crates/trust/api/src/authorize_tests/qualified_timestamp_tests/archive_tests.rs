// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use identity_trust_tsl_core::TrustedList;
use reallyme_crypto::sha2::digest as sha256;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    ArchiveQualifiedTimestamp, ArchivedQualifiedTimestamp,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use zeroize::Zeroizing;

use crate::authorize::{sealed, AuthenticatedTrustedList};
use crate::{
    archive_qualified_timestamp, verify_archived_qualified_timestamp,
    QualifiedTimestampArchiveError as Error,
};

use super::{
    bytes_to_base64, list_document, parse_tsl_xml, request, GOOD, GRANTED, QUALIFIED_TYPE, REQUEST,
    SIGNER,
};

struct FixtureList {
    list: TrustedList,
    exact_xml_sha256: [u8; 32],
}

impl sealed::Sealed for FixtureList {}

impl AuthenticatedTrustedList for FixtureList {
    fn authenticated_list(&self) -> &TrustedList {
        &self.list
    }

    fn authenticated_document_sha256(&self) -> Option<[u8; 32]> {
        Some(self.exact_xml_sha256)
    }
}

fn archive_request() -> (ArchiveQualifiedTimestamp, FixtureList) {
    let xml = list_document(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let list = FixtureList {
        list: parse_tsl_xml(&xml).unwrap(),
        exact_xml_sha256: *sha256(xml.as_bytes()).as_bytes(),
    };
    (
        ArchiveQualifiedTimestamp::default()
            .with_signed_timestamp(request())
            .with_trusted_list_xml_utf8(xml.into_bytes()),
        list,
    )
}

#[test]
fn qualified_timestamp_archive_retains_exact_signed_validation_evidence() {
    let (input, list) = archive_request();
    let archive = archive_qualified_timestamp(input.clone(), &list).unwrap();
    let retained = archive.validation_data.as_option().unwrap();
    assert_eq!(retained, &input);
    let timestamp = retained.signed_timestamp.as_option().unwrap();
    assert_eq!(timestamp.request_der.as_slice(), REQUEST);
    assert_eq!(
        timestamp
            .certificate_revocation_lists_der
            .first()
            .unwrap()
            .as_slice(),
        GOOD
    );
    let receipt =
        verify_archived_qualified_timestamp(&archive, &request().trust_anchor_der, &list).unwrap();
    assert_eq!(receipt.signer_certificate_der.as_slice(), SIGNER);
}

#[test]
fn qualified_timestamp_archive_refuses_substituted_list_and_unverified_receipt() {
    let (input, list) = archive_request();
    let mut altered = input.trusted_list_xml_utf8.as_slice().to_vec();
    altered.push(b' ');
    assert!(matches!(
        archive_qualified_timestamp(input.clone().with_trusted_list_xml_utf8(altered), &list),
        Err(Error::TrustedListMismatch)
    ));
    let mut archive = archive_qualified_timestamp(input, &list).unwrap();
    assert!(matches!(
        verify_archived_qualified_timestamp(&archive, &[], &list),
        Err(Error::TrustAnchorsMismatch)
    ));
    archive.historical_verification.take();
    assert!(matches!(
        verify_archived_qualified_timestamp(&archive, &request().trust_anchor_der, &list),
        Err(Error::ReceiptMismatch)
    ));
}

#[test]
fn archive_preserves_the_native_timestamp_verification_failure_reason() {
    use crate::{
        QualifiedTimestampVerificationError, TimestampResponseError, TimestampResponseReason,
    };

    let error = Error::from(QualifiedTimestampVerificationError::from(
        TimestampResponseError::from(TimestampResponseReason::InvalidGenerationTime),
    ));
    assert_eq!(
        IdentityCoreErrorReason::from(error),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_INVALID_TIME,
    );
}

#[test]
fn qualified_timestamp_archive_revalidates_after_generated_round_trip() {
    let (input, list) = archive_request();
    let wire = Zeroizing::new(input.encode_to_vec());
    let decoded = ArchiveQualifiedTimestamp::decode(&mut wire.as_slice()).unwrap();
    let archive = archive_qualified_timestamp(decoded, &list).unwrap();
    let wire = Zeroizing::new(archive.encode_to_vec());
    let decoded = ArchivedQualifiedTimestamp::decode(&mut wire.as_slice()).unwrap();
    assert_eq!(archive, decoded);
    assert_eq!(
        verify_archived_qualified_timestamp(&decoded, &request().trust_anchor_der, &list).unwrap(),
        *archive.historical_verification.as_option().unwrap()
    );
}

#[path = "renew_tests.rs"]
mod renew_tests;
