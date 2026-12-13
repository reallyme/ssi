// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    ExtendQualifiedSignatureValidationData, ExtendedQualifiedSignatureValidationData,
};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    ArchiveQualifiedTimestamp, RenewedQualifiedTimestamp, TimestampResponseProfile,
    VerifyTimestampResponse,
};
use reallyme_ssi_proto::GuardedBytes;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::qualified_signature::workflow::{
    extend_validation_data, SignatureValidationExtensionError,
};
use crate::QualifiedTimestampRenewalError;

use super::{archive_qualified_timestamp, fixture, fixture_list, sha256, FixtureList, JADES};

const EXTENSION_ROOT: &[u8] =
    include_bytes!("../../tests/fixtures/jades-validation-extension/root.der");
const EXTENSION_SIGNER: &[u8] =
    include_bytes!("../../tests/fixtures/jades-validation-extension/signer.der");
const EXTENSION_CRL: &[u8] =
    include_bytes!("../../tests/fixtures/jades-validation-extension/good.crl");
const EXTENSION_QUERY: &[u8] =
    include_bytes!("../../tests/fixtures/jades-validation-extension/request.der");
const EXTENSION_REPLY: &[u8] =
    include_bytes!("../../tests/fixtures/jades-validation-extension/precise.der");
const EXTENSION_TIME: i64 = 1_796_752_717;

fn extended(
    fixture: &super::Fixture,
) -> (
    ExtendQualifiedSignatureValidationData,
    FixtureList,
    Vec<GuardedBytes>,
) {
    let list = fixture_list(
        EXTENSION_SIGNER,
        "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
        "",
    );
    let trust_roots = vec![EXTENSION_ROOT.to_vec().into()];
    let request = VerifyTimestampResponse::default()
        .with_request_der(EXTENSION_QUERY.to_vec())
        .with_response_der(EXTENSION_REPLY.to_vec())
        .with_profile(TimestampResponseProfile::EtsiQualifiedToken)
        .with_trust_anchor_der(trust_roots.clone())
        .with_certificate_revocation_lists_der(vec![EXTENSION_CRL.to_vec().into()])
        .with_not_before_unix_seconds(EXTENSION_TIME)
        .with_not_after_unix_seconds(EXTENSION_TIME);
    let renewal = archive_qualified_timestamp(
        ArchiveQualifiedTimestamp::default()
            .with_signed_timestamp(request)
            .with_trusted_list_xml_utf8(list.xml.clone()),
        &list,
    )
    .unwrap();
    let previous = fixture.request.signature_timestamp.as_option().unwrap();
    let canonical = Zeroizing::new(previous.encode_to_vec());
    let evidence = ExtendQualifiedSignatureValidationData::default()
        .with_signature(fixture.request.clone())
        .with_archive_renewal(
            RenewedQualifiedTimestamp::default()
                .with_previous_archive_sha256(sha256(canonical.as_slice()).as_bytes().to_vec())
                .with_renewal(renewal),
        );
    (evidence, list, trust_roots)
}

fn extension_observed_at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(EXTENSION_TIME)
        .unwrap()
        .checked_add(Duration::seconds(1))
        .unwrap()
}

#[test]
fn signature_validation_extension_retains_original_signed_bytes_and_authenticated_renewal() {
    let fixture = fixture();
    let (evidence, list, roots) = extended(&fixture);
    let mut trust = fixture.trust();
    trust.observed_at = extension_observed_at();
    let result = extend_validation_data(evidence.clone(), &trust, &roots, &list).unwrap();
    assert_eq!(
        result
            .original
            .as_option()
            .unwrap()
            .compact_jades
            .as_slice(),
        JADES
    );
    assert_eq!(result.archive_renewal, evidence.archive_renewal);
    assert!(result.validation_result.is_set());
}

#[test]
fn signature_validation_extension_rejects_wrong_prior_commitment_and_future_evidence() {
    let fixture = fixture();
    let (evidence, list, roots) = extended(&fixture);
    let mut trust = fixture.trust();
    assert!(matches!(
        extend_validation_data(evidence.clone(), &trust, &roots, &list),
        Err(SignatureValidationExtensionError::FutureRenewal)
    ));
    trust.observed_at = extension_observed_at();
    let broken = evidence
        .archive_renewal
        .as_option()
        .unwrap()
        .clone()
        .with_previous_archive_sha256(vec![0; 32]);
    assert!(matches!(
        extend_validation_data(evidence.with_archive_renewal(broken), &trust, &roots, &list),
        Err(SignatureValidationExtensionError::Renewal(
            QualifiedTimestampRenewalError::Commitment
        ))
    ));
}

#[test]
fn signature_validation_extension_reverifies_generated_evidence_round_trip() {
    let fixture = fixture();
    let (evidence, list, roots) = extended(&fixture);
    let mut trust = fixture.trust();
    trust.observed_at = extension_observed_at();
    let wire = Zeroizing::new(evidence.encode_to_vec());
    let decoded = ExtendQualifiedSignatureValidationData::decode(&mut wire.as_slice()).unwrap();
    let extended = extend_validation_data(decoded, &trust, &roots, &list).unwrap();
    let output = Zeroizing::new(extended.encode_to_vec());
    assert_eq!(
        ExtendedQualifiedSignatureValidationData::decode(&mut output.as_slice()).unwrap(),
        extended
    );
}
