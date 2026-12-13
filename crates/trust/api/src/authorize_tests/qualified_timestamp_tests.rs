// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_codec::base64::bytes_to_base64;
use reallyme_crypto::core::{CryptoError, RngOutputKind};
use reallyme_crypto::csprng::SecureRandom;
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    BuildTimestampRequest, CreateQualifiedTimestamp, CreatedQualifiedTimestamp,
    TimestampImprintAlgorithm, TimestampResponseProfile, VerifiedTimestampResponse,
    VerifyTimestampResponse,
};

use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    certificate_base64, parse_tsl_xml, provider, trusted_list_document, TestAuthenticatedList,
    TrustApiError,
};
use crate::qualified_timestamp::create::request_timestamp;
use crate::{
    verify_qualified_timestamp_response, QualifiedTimestampCreationError as CreationError,
    QualifiedTimestampVerificationError as Error, TimestampResponseReason,
};

const REQUEST: &[u8] =
    include_bytes!("../../../openssl/tests/fixtures/etsi-timestamp-status/request.der");
const REPLY: &[u8] =
    include_bytes!("../../../openssl/tests/fixtures/etsi-timestamp-status/precise.der");
const ROOT: &[u8] =
    include_bytes!("../../../openssl/tests/fixtures/etsi-timestamp-status/root.der");
const SIGNER: &[u8] =
    include_bytes!("../../../openssl/tests/fixtures/etsi-timestamp-status/signer.der");
const GOOD: &[u8] =
    include_bytes!("../../../openssl/tests/fixtures/etsi-timestamp-status/good.crl");
const REVOKED: &[u8] =
    include_bytes!("../../../openssl/tests/fixtures/etsi-timestamp-status/revoked.crl");
const GEN_TIME: i64 = 1_796_747_748;
const GRANTED: &str = "granted";
const ENDPOINT: &str = "https://tsa.example/timestamp";
const QUALIFIED_TYPE: &str = "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST";

fn request() -> VerifyTimestampResponse {
    VerifyTimestampResponse::default()
        .with_profile(TimestampResponseProfile::EtsiQualifiedToken)
        .with_request_der(REQUEST.to_vec())
        .with_response_der(REPLY.to_vec())
        .with_trust_anchor_der(vec![ROOT.to_vec().into()])
        .with_not_before_unix_seconds(GEN_TIME)
        .with_not_after_unix_seconds(GEN_TIME)
        .with_certificate_revocation_lists_der(vec![GOOD.to_vec().into()])
}

fn list(certificate: &str, service_type: &str, status: &str) -> TestAuthenticatedList {
    let document = list_document(certificate, service_type, status);
    TestAuthenticatedList(parse_tsl_xml(&document).unwrap())
}

fn list_document(certificate: &str, service_type: &str, status: &str) -> String {
    let services = format!(
        r#"<TSPService><ServiceInformation><ServiceTypeIdentifier>{service_type}</ServiceTypeIdentifier><ServiceName><Name xml:lang="en">Timestamp service</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509Certificate>{certificate}</X509Certificate></DigitalId></ServiceDigitalIdentity><ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/{status}</ServiceStatus><StatusStartingTime>2026-12-01T00:00:00Z</StatusStartingTime><ServiceSupplyPoints><ServiceSupplyPoint>{ENDPOINT}</ServiceSupplyPoint></ServiceSupplyPoints></ServiceInformation></TSPService>"#
    );
    trusted_list_document(&provider(&services))
        .replace("2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z")
        .replace("2026-02-01T00:00:00Z", "2027-01-01T00:00:00Z")
}

#[test]
fn validates_a_qualified_timestamp_with_a_complete_signed_crl_and_exact_granted_service_key() {
    let list = list(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let result = verify_qualified_timestamp_response(&request(), &list).unwrap();
    assert_eq!(result.signer_certificate_der.as_slice(), SIGNER);
    assert_eq!(result.declared_accuracy_micros, Some(125_000));
    assert_eq!(result.generated_at_unix_seconds, GEN_TIME);
    assert_eq!(result.generated_at_nanos, 125_000_000);
}

#[test]
fn verifies_a_qualified_timestamp_after_generated_request_and_response_round_trip() {
    let encoded_request = Zeroizing::new(request().encode_to_vec());
    let decoded =
        Zeroizing::new(VerifyTimestampResponse::decode(&mut encoded_request.as_slice()).unwrap());
    let list = list(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let verified = verify_qualified_timestamp_response(&decoded, &list).unwrap();
    let encoded_response = Zeroizing::new(verified.encode_to_vec());
    let result = Zeroizing::new(
        VerifiedTimestampResponse::decode(&mut encoded_response.as_slice()).unwrap(),
    );
    assert_eq!(verified, *result);
    assert_eq!(result.signer_certificate_der.as_slice(), SIGNER);
}

#[test]
fn rejects_unqualified_or_revoked_services_and_missing_certificate_status() {
    let signer = bytes_to_base64(SIGNER);
    let granted = list(&signer, QUALIFIED_TYPE, GRANTED);
    let revoked = request().with_certificate_revocation_lists_der(vec![REVOKED.to_vec().into()]);
    let failure = verify_qualified_timestamp_response(&revoked, &granted).unwrap_err();
    assert!(
        matches!(failure, Error::Timestamp(error) if error.reason == TimestampResponseReason::VerificationFailed)
    );
    let mut unavailable = request();
    unavailable.certificate_revocation_lists_der.clear();
    assert!(matches!(
        verify_qualified_timestamp_response(&unavailable, &granted),
        Err(Error::CertificateStatusRequired)
    ));
    assert!(matches!(
        verify_qualified_timestamp_response(
            &request().with_profile(TimestampResponseProfile::Rfc3161),
            &granted
        ),
        Err(Error::ProfileRequired)
    ));

    let withdrawn = list(&signer, QUALIFIED_TYPE, "withdrawn");
    assert!(matches!(
        verify_qualified_timestamp_response(&request(), &withdrawn),
        Err(Error::TrustedService(TrustApiError::ServiceNotActive))
    ));
    let wrong_service = list(
        &signer,
        "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q",
        GRANTED,
    );
    assert!(matches!(
        verify_qualified_timestamp_response(&request(), &wrong_service),
        Err(Error::TrustedService(TrustApiError::ServiceTypeMismatch))
    ));
    let wrong_key = list(&certificate_base64(), QUALIFIED_TYPE, GRANTED);
    assert!(matches!(
        verify_qualified_timestamp_response(&request(), &wrong_key),
        Err(Error::TrustedService(TrustApiError::NotAuthorized))
    ));
}

struct FixtureNonce([u8; 16]);

impl SecureRandom for FixtureNonce {
    fn fill_secure(&mut self, output: &mut [u8], kind: RngOutputKind) -> Result<(), CryptoError> {
        assert_eq!(kind, RngOutputKind::Generic);
        output.copy_from_slice(&self.0);
        Ok(())
    }
}

fn fixture_nonce() -> FixtureNonce {
    // This is the nonce retained in the independently issued OpenSSL reply.
    FixtureNonce(0x6dffae1089d85c89_u128.to_be_bytes())
}

fn creation_request() -> CreateQualifiedTimestamp {
    let imprint = BuildTimestampRequest::default()
        .with_imprint_algorithm(TimestampImprintAlgorithm::Sha256)
        .with_message_imprint(vec![0x3d; 32])
        .with_policy_oid("0.4.0.2023.1.1");
    CreateQualifiedTimestamp::default()
        .with_authority_endpoint(ENDPOINT)
        .with_imprint(imprint)
        .with_trust_anchor_der(vec![ROOT.to_vec().into()])
        .with_certificate_revocation_lists_der(vec![GOOD.to_vec().into()])
}

#[test]
fn qualified_timestamp_creation_binds_exact_imprint_nonce_policy_and_published_service() {
    let trusted_list = list(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let input = creation_request();
    let exact_request = Zeroizing::new(input.encode_to_vec());
    let decoded = CreateQualifiedTimestamp::decode(&mut exact_request.as_slice()).unwrap();
    let created = request_timestamp(
        &decoded,
        &trusted_list,
        &mut fixture_nonce(),
        OffsetDateTime::from_unix_timestamp(GEN_TIME).unwrap(),
        |endpoint, query| {
            assert_eq!(endpoint, ENDPOINT);
            assert!(!query.is_empty());
            Ok(Zeroizing::new(REPLY.to_vec()))
        },
    )
    .unwrap();
    assert_eq!(created.response_der.as_slice(), REPLY);
    assert_eq!(
        created.verification.as_option().unwrap().generated_at_nanos,
        125_000_000
    );
    let exact_response = Zeroizing::new(created.encode_to_vec());
    let output = CreatedQualifiedTimestamp::decode(&mut exact_response.as_slice()).unwrap();
    assert_eq!(output, created);
}

#[test]
fn qualified_timestamp_creation_rejects_unpublished_endpoints_and_replayed_responses() {
    let trusted_list = list(&bytes_to_base64(SIGNER), QUALIFIED_TYPE, GRANTED);
    let now = OffsetDateTime::from_unix_timestamp(GEN_TIME).unwrap();
    let outside_list =
        creation_request().with_authority_endpoint("https://unlisted.example/timestamp");
    let mut outside_call = false;
    assert!(matches!(
        request_timestamp(
            &outside_list,
            &trusted_list,
            &mut fixture_nonce(),
            now,
            |_, _| {
                outside_call = true;
                Err(CreationError::Transport)
            }
        ),
        Err(CreationError::Authority(TrustApiError::NotAuthorized))
    ));
    assert!(!outside_call);

    let different_nonce = &mut FixtureNonce([0xab; 16]);
    let result = request_timestamp(
        &creation_request(),
        &trusted_list,
        different_nonce,
        now,
        |_, _| Ok(Zeroizing::new(REPLY.to_vec())),
    );
    assert!(matches!(
        result,
        Err(CreationError::Verification(Error::Timestamp(error)))
            if error.reason == TimestampResponseReason::VerificationFailed
    ));
}

#[path = "qualified_timestamp_tests/status_tests.rs"]
mod status_tests;

#[path = "qualified_timestamp_tests/archive_tests.rs"]
mod archive_tests;
