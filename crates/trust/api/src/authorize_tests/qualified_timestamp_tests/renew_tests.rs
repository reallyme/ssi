// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use identity_trust_openssl::timestamp::timestamp_request_matches_sha256;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    ArchivedQualifiedTimestamp, QualifiedTimestampRenewalAuthority, RenewQualifiedTimestamp,
    RenewedQualifiedTimestamp,
};
use reallyme_ssi_proto::GuardedBytes;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::qualified_timestamp::renew::renew_at;
use crate::{
    verify_qualified_timestamp_renewal, QualifiedTimestampRenewalError as Error,
    QualifiedTimestampRenewalTrust,
};

use super::super::{FixtureNonce, ENDPOINT, REVOKED, ROOT};
use super::{
    archive_qualified_timestamp, archive_request, bytes_to_base64, list_document, parse_tsl_xml,
    sha256, FixtureList, GOOD, GRANTED, QUALIFIED_TYPE,
};

const NEW_ROOT: &[u8] =
    include_bytes!("../../../../openssl/tests/fixtures/etsi-timestamp-renewal/root.der");
const NEW_SIGNER: &[u8] =
    include_bytes!("../../../../openssl/tests/fixtures/etsi-timestamp-renewal/signer.der");
const NEW_CRL: &[u8] =
    include_bytes!("../../../../openssl/tests/fixtures/etsi-timestamp-renewal/good.crl");
const NEW_REPLY: &[u8] =
    include_bytes!("../../../../openssl/tests/fixtures/etsi-timestamp-renewal/precise.der");
const NEW_TIME: i64 = 1_796_751_188;
const NEW_NONCE: u128 = 0x58b2e8f61c3394fe;

struct RenewalFixture {
    previous: ArchivedQualifiedTimestamp,
    request: RenewQualifiedTimestamp,
    historical_list: FixtureList,
    renewal_list: FixtureList,
    previous_roots: Vec<GuardedBytes>,
    successor_roots: Vec<GuardedBytes>,
}

impl RenewalFixture {
    fn trust(&self) -> QualifiedTimestampRenewalTrust<'_> {
        QualifiedTimestampRenewalTrust {
            previous_trust_anchors: &self.previous_roots,
            previous_trusted_list: &self.historical_list,
            renewal_trusted_list: &self.renewal_list,
        }
    }

    fn renew(&self, request: &RenewQualifiedTimestamp) -> Result<RenewedQualifiedTimestamp, Error> {
        let archive = Zeroizing::new(self.previous.encode_to_vec());
        let digest = sha256(archive.as_slice());
        renew_at(
            request,
            &self.trust(),
            &mut FixtureNonce(NEW_NONCE.to_be_bytes()),
            OffsetDateTime::from_unix_timestamp(NEW_TIME).unwrap(),
            |endpoint, query| {
                assert_eq!(endpoint, ENDPOINT);
                assert!(timestamp_request_matches_sha256(query, digest.as_bytes()).unwrap());
                Ok(Zeroizing::new(NEW_REPLY.to_vec()))
            },
        )
    }
}

fn renewal_fixture() -> RenewalFixture {
    let (input, historical_list) = archive_request();
    let previous = archive_qualified_timestamp(input, &historical_list).unwrap();
    let xml = list_document(&bytes_to_base64(NEW_SIGNER), QUALIFIED_TYPE, GRANTED);
    let renewal_list = FixtureList {
        list: parse_tsl_xml(&xml).unwrap(),
        exact_xml_sha256: *sha256(xml.as_bytes()).as_bytes(),
    };
    let successor_roots = vec![NEW_ROOT.to_vec().into()];
    let authority = QualifiedTimestampRenewalAuthority::default()
        .with_authority_endpoint(ENDPOINT)
        .with_policy_oid("0.4.0.2023.1.1")
        .with_trust_anchor_der(successor_roots.clone())
        .with_certificate_revocation_lists_der(vec![NEW_CRL.to_vec().into()])
        .with_trusted_list_xml_utf8(xml.into_bytes());
    let request = RenewQualifiedTimestamp::default()
        .with_previous(previous.clone())
        .with_renewal_authority(authority)
        .with_previous_current_certificate_revocation_lists_der(vec![GOOD.to_vec().into()]);
    RenewalFixture {
        previous,
        request,
        historical_list,
        renewal_list,
        previous_roots: vec![ROOT.to_vec().into()],
        successor_roots,
    }
}

#[test]
fn qualified_timestamp_renewal_authenticates_signed_commitment_to_exact_prior_archive() {
    let fixture = renewal_fixture();
    let renewed = fixture.renew(&fixture.request).unwrap();
    verify_qualified_timestamp_renewal(
        &fixture.previous,
        &renewed,
        &fixture.successor_roots,
        &fixture.trust(),
    )
    .unwrap();
    assert_eq!(
        renewed
            .renewal
            .as_option()
            .unwrap()
            .historical_verification
            .as_option()
            .unwrap()
            .signer_certificate_der
            .as_slice(),
        NEW_SIGNER,
    );
}

#[test]
fn qualified_timestamp_renewal_refuses_revoked_history_and_commitment_substitution() {
    let fixture = renewal_fixture();
    let revoked = fixture
        .request
        .clone()
        .with_previous_current_certificate_revocation_lists_der(vec![REVOKED.to_vec().into()]);
    assert!(matches!(
        fixture.renew(&revoked),
        Err(Error::PriorAuthorityStatus)
    ));

    let substituted = fixture
        .renew(&fixture.request)
        .unwrap()
        .with_previous_archive_sha256(vec![0u8; 32]);
    assert!(matches!(
        verify_qualified_timestamp_renewal(
            &fixture.previous,
            &substituted,
            &fixture.successor_roots,
            &fixture.trust()
        ),
        Err(Error::Commitment)
    ));
}

#[test]
fn qualified_timestamp_renewal_requires_the_imprint_signed_by_the_replacement_authority() {
    let fixture = renewal_fixture();
    let renewed = fixture.renew(&fixture.request).unwrap();
    let retained = fixture
        .previous
        .validation_data
        .as_option()
        .unwrap()
        .clone();
    let request = retained.signed_timestamp.as_option().unwrap().clone();
    let widened_before = request
        .not_before_unix_seconds
        .unwrap()
        .checked_sub(1)
        .unwrap();
    let substituted = fixture.previous.clone().with_validation_data(
        retained.with_signed_timestamp(request.with_not_before_unix_seconds(widened_before)),
    );
    let encoded = Zeroizing::new(substituted.encode_to_vec());
    let digest = sha256(encoded.as_slice());
    let forged = renewed.with_previous_archive_sha256(digest.as_bytes().to_vec());
    assert!(matches!(
        verify_qualified_timestamp_renewal(
            &substituted,
            &forged,
            &fixture.successor_roots,
            &fixture.trust(),
        ),
        Err(Error::Commitment)
    ));
}

#[test]
fn qualified_timestamp_renewal_verifies_generated_round_trip() {
    let fixture = renewal_fixture();
    let request = Zeroizing::new(fixture.request.encode_to_vec());
    let decoded = RenewQualifiedTimestamp::decode(&mut request.as_slice()).unwrap();
    let renewed = fixture.renew(&decoded).unwrap();
    let wire = Zeroizing::new(renewed.encode_to_vec());
    let decoded = RenewedQualifiedTimestamp::decode(&mut wire.as_slice()).unwrap();
    assert_eq!(decoded, renewed);
    verify_qualified_timestamp_renewal(
        &fixture.previous,
        &decoded,
        &fixture.successor_roots,
        &fixture.trust(),
    )
    .unwrap();
}
