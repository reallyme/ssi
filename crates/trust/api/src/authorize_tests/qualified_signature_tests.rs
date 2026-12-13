// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(
    feature = "native",
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_arch = "wasm32"
    ))
))]

use buffa::Message;
use envelopes_x509::{parse_cert_der, X509Certificate};
use identity_revocation_core::crl_openssl::{
    parse_crl_der_with_policy, CrlChecker, CrlVerificationProfile,
};
use identity_trust_tsl_core::TrustedList;
use reallyme_crypto::sha2::digest as sha256;
use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    ElectronicSignatureKind, QualifiedJadesValidationPolicy, ValidateQualifiedJadesSignature,
    ValidatedQualifiedJadesSignature,
};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    ArchiveQualifiedTimestamp, TimestampResponseProfile, VerifyTimestampResponse,
};
use reallyme_ssi_proto::GuardedBytes;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::qualified_signature::{
    validate_qualified_jades_signature, QualifiedJadesTrust, QualifiedJadesValidationError as Error,
};
use crate::{archive_qualified_timestamp, AuthenticatedTrustedList};

use super::{
    parse_tsl_xml, provider, qualification_and_additional_info_extensions, trusted_list_document,
};

const ROOT: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/ca.der");
const SIGNER: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/signer.der");
const CRL: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/ca.crl");
const JADES: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/signature.jws");
const TSA_ROOT: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/tsa-root.der");
const TSA_SIGNER: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/tsa-signer.der");
const TSA_CRL: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/tsa-good.crl");
const TSA_QUERY: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/tsa-request.der");
const TSA_REPLY: &[u8] = include_bytes!("../../tests/fixtures/qualified-jades/tsa-precise.der");
const PROOF_AT: i64 = 1_796_752_366;

const SEAL_PROOF_AT: i64 = 1_796_752_437;

struct FixtureList {
    normalized: TrustedList,
    xml: Vec<u8>,
}

impl super::super::sealed::Sealed for FixtureList {}

impl AuthenticatedTrustedList for FixtureList {
    fn authenticated_list(&self) -> &TrustedList {
        &self.normalized
    }

    fn authenticated_document_sha256(&self) -> Option<[u8; 32]> {
        Some(*sha256(&self.xml).as_bytes())
    }
}

fn fixture_list(certificate: &[u8], service_type: &str, extra: &str) -> FixtureList {
    let certificate = reallyme_codec::base64::bytes_to_base64(certificate);
    let services = format!(
        r#"<TSPService><ServiceInformation><ServiceTypeIdentifier>{service_type}</ServiceTypeIdentifier><ServiceName><Name xml:lang="en">Qualified service</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509Certificate>{certificate}</X509Certificate></DigitalId></ServiceDigitalIdentity><ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus><StatusStartingTime>2026-12-01T00:00:00Z</StatusStartingTime>{extra}</ServiceInformation></TSPService>"#,
    );
    let xml = trusted_list_document(&provider(&services))
        .replace("2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z")
        .replace("2026-02-01T00:00:00Z", "2027-01-01T00:00:00Z");
    FixtureList {
        normalized: parse_tsl_xml(&xml).unwrap(),
        xml: xml.into_bytes(),
    }
}

struct Fixture {
    policy: QualifiedJadesValidationPolicy,
    request: ValidateQualifiedJadesSignature,
    signer_list: FixtureList,
    timestamp_list: FixtureList,
    signer_roots: Vec<X509Certificate>,
    timestamp_roots: Vec<GuardedBytes>,
    signer_status: CrlChecker,
    proof_at: i64,
}

impl Fixture {
    fn trust(&self) -> QualifiedJadesTrust<'_> {
        QualifiedJadesTrust {
            policy: &self.policy,
            signer_trust_anchors: &self.signer_roots,
            signer_status: &self.signer_status,
            signer_list: &self.signer_list,
            timestamp_trust_anchors: &self.timestamp_roots,
            timestamp_list: &self.timestamp_list,
            observed_at: OffsetDateTime::from_unix_timestamp(self.proof_at)
                .unwrap()
                .checked_add(Duration::seconds(1))
                .unwrap(),
        }
    }
}

fn fixture() -> Fixture {
    fixture_for_signature(ProofFixtures {
        kind: ElectronicSignatureKind::Signature,
        root: ROOT,
        signer: SIGNER,
        crl: CRL,
        jades: JADES,
        tsa_root: TSA_ROOT,
        tsa_signer: TSA_SIGNER,
        tsa_crl: TSA_CRL,
        tsa_query: TSA_QUERY,
        tsa_reply: TSA_REPLY,
        proof_at: PROOF_AT,
        qualifier: "QCForESig",
        service_scope: "ForeSignatures",
    })
}

struct ProofFixtures {
    kind: ElectronicSignatureKind,
    root: &'static [u8],
    signer: &'static [u8],
    crl: &'static [u8],
    jades: &'static [u8],
    tsa_root: &'static [u8],
    tsa_signer: &'static [u8],
    tsa_crl: &'static [u8],
    tsa_query: &'static [u8],
    tsa_reply: &'static [u8],
    proof_at: i64,
    qualifier: &'static str,
    service_scope: &'static str,
}

fn fixture_for_signature(input: ProofFixtures) -> Fixture {
    let timestamp_list = fixture_list(
        input.tsa_signer,
        "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
        "",
    );
    let timestamp_roots = vec![input.tsa_root.to_vec().into()];
    let evidence = VerifyTimestampResponse::default()
        .with_profile(TimestampResponseProfile::EtsiQualifiedToken)
        .with_request_der(input.tsa_query.to_vec())
        .with_response_der(input.tsa_reply.to_vec())
        .with_trust_anchor_der(timestamp_roots.clone())
        .with_certificate_revocation_lists_der(vec![input.tsa_crl.to_vec().into()])
        .with_not_before_unix_seconds(input.proof_at)
        .with_not_after_unix_seconds(input.proof_at);
    let timestamp_archive = archive_qualified_timestamp(
        ArchiveQualifiedTimestamp::default()
            .with_signed_timestamp(evidence)
            .with_trusted_list_xml_utf8(timestamp_list.xml.clone()),
        &timestamp_list,
    )
    .unwrap();
    let signer_status = CrlChecker::new(vec![parse_crl_der_with_policy(
        input.crl,
        input.root,
        CrlVerificationProfile::CompleteIssuer,
    )
    .unwrap()]);
    let signature_scope = qualification_and_additional_info_extensions(
        &format!(
            r#"<sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/{}"/>"#,
            input.qualifier
        ),
        &format!(
            "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/{}",
            input.service_scope
        ),
    );
    Fixture {
        policy: QualifiedJadesValidationPolicy::default()
            .with_kind(input.kind)
            .with_policy_id("https://policy.example/qualified/v1")
            .with_policy_document_sha256(
                sha256(b"ReallyMe synthetic signature validation policy")
                    .as_bytes()
                    .to_vec(),
            ),
        request: ValidateQualifiedJadesSignature::default()
            .with_compact_jades(input.jades.to_vec())
            .with_signer_certificate_der(input.signer.to_vec())
            .with_expected_document_sha256(
                sha256(b"Attached synthetic signer document")
                    .as_bytes()
                    .to_vec(),
            )
            .with_signature_timestamp(timestamp_archive),
        signer_list: fixture_list(
            input.root,
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            &signature_scope,
        ),
        timestamp_list,
        signer_roots: vec![parse_cert_der(input.root).unwrap()],
        timestamp_roots,
        signer_status,
        proof_at: input.proof_at,
    }
}

#[test]
fn validates_a_qualified_jades_signature_with_independent_time_and_certificate_status() {
    let fixture = fixture();
    let result = validate_qualified_jades_signature(&fixture.request, &fixture.trust()).unwrap();
    assert_eq!(
        result.kind.as_known(),
        Some(ElectronicSignatureKind::Signature)
    );
    assert_eq!(result.proof_of_existence_unix_seconds, PROOF_AT);
    assert_eq!(result.proof_of_existence_nanos, 125_000_000);
    assert_eq!(
        result.signer_certificate_sha256.as_slice(),
        sha256(SIGNER).as_bytes()
    );
    assert_eq!(result.signer_path_sha256.len(), 2);
    assert_eq!(
        result.signer_path_sha256.last().unwrap().as_slice(),
        sha256(ROOT).as_bytes()
    );
}

#[test]
fn rejects_wrong_document_policy_and_conflicting_qualified_device_evidence() {
    let fixture = fixture();
    let wrong_document = fixture
        .request
        .clone()
        .with_expected_document_sha256(vec![0; 32]);
    assert!(matches!(
        validate_qualified_jades_signature(&wrong_document, &fixture.trust()),
        Err(Error::Document)
    ));
    let wrong_policy = fixture
        .policy
        .clone()
        .with_policy_document_sha256(vec![0; 32]);
    let mut trust = fixture.trust();
    trust.policy = &wrong_policy;
    assert!(matches!(
        validate_qualified_jades_signature(&fixture.request, &trust),
        Err(Error::Policy)
    ));
    let negative_scope = qualification_and_additional_info_extensions(
        r#"<sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCNoQSCD"/>"#,
        "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures",
    );
    let without_device = fixture_list(
        ROOT,
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
        &negative_scope,
    );
    let mut trust = fixture.trust();
    trust.signer_list = &without_device;
    assert!(matches!(
        validate_qualified_jades_signature(&fixture.request, &trust),
        Err(Error::Authorization(_))
    ));
}

#[test]
fn qualified_jades_validation_uses_generated_request_and_result() {
    let fixture = fixture();
    let input = Zeroizing::new(fixture.request.encode_to_vec());
    let decoded = ValidateQualifiedJadesSignature::decode(&mut input.as_slice()).unwrap();
    let verified = validate_qualified_jades_signature(&decoded, &fixture.trust()).unwrap();
    let output = Zeroizing::new(verified.encode_to_vec());
    assert_eq!(
        ValidatedQualifiedJadesSignature::decode(&mut output.as_slice()).unwrap(),
        verified
    );
}

#[test]
fn validates_a_qualified_jades_seal_only_against_its_legal_person_policy() {
    let fixture = fixture_for_signature(ProofFixtures {
        kind: ElectronicSignatureKind::Seal,
        root: include_bytes!("../../tests/fixtures/qualified-jades-seal/ca.der"),
        signer: include_bytes!("../../tests/fixtures/qualified-jades-seal/signer.der"),
        crl: include_bytes!("../../tests/fixtures/qualified-jades-seal/ca.crl"),
        jades: include_bytes!("../../tests/fixtures/qualified-jades-seal/signature.jws"),
        tsa_root: include_bytes!("../../tests/fixtures/qualified-jades-seal/tsa-root.der"),
        tsa_signer: include_bytes!("../../tests/fixtures/qualified-jades-seal/tsa-signer.der"),
        tsa_crl: include_bytes!("../../tests/fixtures/qualified-jades-seal/tsa-good.crl"),
        tsa_query: include_bytes!("../../tests/fixtures/qualified-jades-seal/tsa-request.der"),
        tsa_reply: include_bytes!("../../tests/fixtures/qualified-jades-seal/tsa-precise.der"),
        proof_at: SEAL_PROOF_AT,
        qualifier: "QCForESeal",
        service_scope: "ForeSeals",
    });
    let result = validate_qualified_jades_signature(&fixture.request, &fixture.trust()).unwrap();
    assert_eq!(result.kind.as_known(), Some(ElectronicSignatureKind::Seal));
    let wrong = fixture
        .policy
        .clone()
        .with_kind(ElectronicSignatureKind::Signature);
    let mut trust = fixture.trust();
    trust.policy = &wrong;
    assert!(matches!(
        validate_qualified_jades_signature(&fixture.request, &trust),
        Err(Error::Authorization(_))
    ));
}

#[path = "signing_workflow_tests.rs"]
mod signing_workflow_tests;

#[path = "validation_extension_tests.rs"]
mod validation_extension_tests;
