// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end authorization of a QEAA issuer through a signed Member State list.

#![cfg(all(
    feature = "native",
    feature = "xmlsec-ffi",
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_arch = "wasm32"
    ))
))]
#![allow(clippy::expect_used)]

#[path = "trusted_list_service_vector_tests/es256.rs"]
mod es256;

use envelopes_x509::{
    parse_cert_pem,
    policy::{TrustAnchorRequirement, X509Policy},
    X509Certificate,
};
use identity_credential_trust_api::authorize::{
    authorize_issuer_for_service, TrustedListServiceId,
};
use identity_credential_trust_api::tsl::{
    ingest_trusted_list_from_authenticated_pointer, TrustedListPointerIngestion, TslMediaType,
};
use identity_credential_trust_api::{
    ingest_eu_trusted_list, AuthorizationPurpose, OpenSslSignatureVerifier, TrustApiError,
    TrustedListAnchors, VerifiedTrustedList,
};
use identity_revocation_core::crl_openssl::{
    parse_crl_der_with_policy, CrlChecker, CrlVerificationProfile, DEFAULT_MAX_CRL_AGE_SECS,
};
use identity_revocation_core::StatusChecker;
use identity_trust_tsl_core::{TslError, TslPointerPolicyFailure};
use reallyme_crypto::sha2::digest as sha256;
use reallyme_ssi_proto::generated::proto::identity::trust::v1 as trust_pb;
use reallyme_trust_core::{
    evaluate_trust_decision, CertificatePosition, CertificateStatus, CertificateStatusPolicy,
    StatusRequirement, TrustConfig, TrustDecision, TrustEvaluationContext, TrustOutcome,
    TrustPolicyId, TrustPurpose, TrustSourceEvidence,
};
use time::OffsetDateTime;

const MEMBER_STATE: &str =
    include_str!("../../tsl-openssl/tests/fixtures/service-authorization/member-state.xml");
const QEAA_ISSUER: &[u8] =
    include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/qeaa-issuer.pem");
const FIRST_PUBLICATION: &[u8] = include_bytes!(
    "../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/member-state.xml"
);
const SECOND_PUBLICATION: &[u8] = include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/member-state-sequence-2.xml");
const CONFLICTING_PUBLICATION: &[u8] = include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/member-state-sequence-2-conflict.xml");
const PUBLICATION_QEAA_ISSUER: &[u8] = include_bytes!(
    "../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/qeaa-issuer.pem"
);
const EVALUATION_UNIX: i64 = 1_800_000_000;
const QEAA_START_UNIX: i64 = 1_797_033_600;
const MEMBER_STATE_URL: &str = "https://example.test/mt.xml";
const ALTERNATE_MEMBER_STATE_URL: &str = "https://example.test/alternate-mt.xml";
const PURPOSE: AuthorizationPurpose = AuthorizationPurpose::QeaaIssuer;

struct ListFixtures {
    lotl: &'static [u8],
    lotl_root: &'static [u8],
    lotl_signer: &'static [u8],
    lotl_crl: &'static [u8],
    member_root: &'static [u8],
    member_crl: &'static [u8],
}

const ORIGINAL: ListFixtures = ListFixtures {
    lotl: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/lotl.xml"),
    lotl_root: include_bytes!(
        "../../tsl-openssl/tests/fixtures/service-authorization/lotl-root.pem"
    ),
    lotl_signer: include_bytes!(
        "../../tsl-openssl/tests/fixtures/service-authorization/lotl-signer.pem"
    ),
    lotl_crl: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/lotl.crl.der"),
    member_root: include_bytes!(
        "../../tsl-openssl/tests/fixtures/service-authorization/member-state-root.pem"
    ),
    member_crl: include_bytes!(
        "../../tsl-openssl/tests/fixtures/service-authorization/member-state.crl.der"
    ),
};

const PUBLICATIONS: ListFixtures = ListFixtures {
    lotl: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/lotl.xml"),
    lotl_root: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/lotl-root.pem"),
    lotl_signer: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/lotl-signer.pem"),
    lotl_crl: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/lotl.crl.der"),
    member_root: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/member-state-root.pem"),
    member_crl: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/member-state.crl.der"),
};

const ALTERNATE_PUBLICATIONS: ListFixtures = ListFixtures {
    lotl: include_bytes!("../../tsl-openssl/tests/fixtures/service-authorization/publication-sequence/lotl-alternate-pointer.xml"),
    ..PUBLICATIONS
};

struct AuthenticatedFixture {
    parent: VerifiedTrustedList,
    member_anchors: TrustedListAnchors,
    member_root: X509Certificate,
    member_status: CrlChecker,
    member_status_sha256: [u8; 32],
    now: OffsetDateTime,
}

impl AuthenticatedFixture {
    fn load(files: &ListFixtures) -> Self {
        let now = OffsetDateTime::from_unix_timestamp(EVALUATION_UNIX).expect("fixture time");
        let lotl_root = parse_cert_pem(files.lotl_root).expect("LOTL root certificate");
        let lotl_status = complete_crl(files.lotl_crl, &lotl_root);
        let lotl_anchors = TrustedListAnchors::new(vec![lotl_root]).expect("LOTL trust anchor");
        let bootstrap = parse_cert_pem(files.lotl_signer).expect("LOTL bootstrap certificate");
        let parent =
            ingest_eu_trusted_list(files.lotl, &lotl_anchors, &bootstrap, 4, now, &lotl_status)
                .expect("LOTL must pass XMLDSig, bootstrap signer trust, and freshness");
        let member_root = parse_cert_pem(files.member_root).expect("Member State root certificate");
        Self {
            parent,
            member_anchors: TrustedListAnchors::new(vec![member_root.clone()])
                .expect("Member State trust anchor"),
            member_status: complete_crl(files.member_crl, &member_root),
            member_status_sha256: sha256(files.member_crl).into_bytes(),
            member_root,
            now,
        }
    }

    fn ingest_member(
        &self,
        xml: &[u8],
        last_accepted_sequence_number: u64,
    ) -> Result<VerifiedTrustedList, TrustApiError> {
        self.ingest_member_at_url(xml, last_accepted_sequence_number, MEMBER_STATE_URL)
    }

    fn ingest_member_at_url(
        &self,
        xml: &[u8],
        last_accepted_sequence_number: u64,
        fetched_url: &str,
    ) -> Result<VerifiedTrustedList, TrustApiError> {
        ingest_trusted_list_from_authenticated_pointer(TrustedListPointerIngestion {
            parent: &self.parent,
            pointer_index: 0,
            fetched_url,
            fetched_media_type: TslMediaType::EtsiTrustedListXml,
            xml,
            trust_anchors: &self.member_anchors,
            last_accepted_sequence_number,
            now: self.now,
            status_checker: &self.member_status,
        })
    }

    fn evaluate_qeaa(
        &self,
        leaf: &X509Certificate,
        status: Option<&dyn StatusChecker>,
    ) -> TrustDecision {
        let config = TrustConfig {
            trust_roots: vec![self.member_root.clone()],
            now: self.now,
            policy: X509Policy {
                require_leaf_digital_signature: true,
                trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,
                ..Default::default()
            },
            link_policy: Default::default(),
            evaluation: TrustEvaluationContext {
                purpose: TrustPurpose::QeaaIssuer,
                policy_id: TrustPolicyId::EuQeaaV1,
                status_policy: CertificateStatusPolicy {
                    leaf: StatusRequirement::Required,
                    intermediates: StatusRequirement::Required,
                    trust_anchor: StatusRequirement::Exempt,
                },
                source: Some(TrustSourceEvidence {
                    source_id: sha256(&self.member_root.der).into_bytes(),
                    snapshot_id: self.member_status_sha256,
                }),
            },
            direct_trust: Vec::new(),
        };
        evaluate_trust_decision(
            core::slice::from_ref(leaf),
            &config,
            &OpenSslSignatureVerifier::new(),
            status,
        )
        .expect("evaluate the signed issuer certificate and configured root")
    }
}

fn complete_crl(bytes: &[u8], issuer: &X509Certificate) -> CrlChecker {
    let verified =
        parse_crl_der_with_policy(bytes, &issuer.der, CrlVerificationProfile::CompleteIssuer)
            .expect("CRL must authenticate under its configured issuer");
    CrlChecker::new(vec![verified]).with_max_age_secs(DEFAULT_MAX_CRL_AGE_SECS)
}

#[test]
fn signed_member_state_vector_authorizes_the_exact_qeaa_service() {
    let fixture = AuthenticatedFixture::load(&ORIGINAL);
    let member = fixture
        .ingest_member(MEMBER_STATE.as_bytes(), 1)
        .expect("Member State list must pass XMLDSig and authenticated pointer policy");
    assert_eq!(member.list().scheme_territory.as_deref(), Some("MT"));
    assert_eq!(
        member.document_sha256(),
        sha256(MEMBER_STATE.as_bytes()).into_bytes()
    );

    let leaf = parse_cert_pem(QEAA_ISSUER).expect("QEAA issuer certificate");
    let decision = fixture.evaluate_qeaa(&leaf, Some(&fixture.member_status));
    assert_eq!(decision.outcome(), TrustOutcome::Trusted);
    assert!(decision.evidence().certificate_status.iter().any(|status| {
        status.position == CertificatePosition::Leaf && status.status == CertificateStatus::Good
    }));

    let selected = TrustedListServiceId::new(member.document_sha256(), 0, 1);
    let authorization = authorize_issuer_for_service(&decision, &member, PURPOSE, selected)
        .expect("the selected QEAA row must authorize the verified issuer key");
    assert_eq!(authorization.evaluated_at(), fixture.now);
    assert_eq!(authorization.service(), selected);
    assert_eq!(
        authorization.matched_spki_sha256(),
        sha256(&leaf.spki_der).into_bytes()
    );
    assert_eq!(
        authorization.effective_from().unix_seconds(),
        QEAA_START_UNIX
    );
    assert!(authorization.effective_until().is_none());
    let receipt = trust_pb::TrustedListServiceAuthorization::try_from(&authorization)
        .expect("successful authorization projects into the generated receipt");
    assert_eq!(
        receipt.service_type_uri.as_str(),
        "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q"
    );
    assert_eq!(
        receipt.service_status_uri.as_str(),
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
    );

    let other_row = TrustedListServiceId::new(member.document_sha256(), 0, 0);
    assert!(matches!(
        authorize_issuer_for_service(&decision, &member, PURPOSE, other_row),
        Err(TrustApiError::ServiceTypeMismatch)
    ));
    let without_status = fixture.evaluate_qeaa(&leaf, None);
    let wire = reallyme_trust::project_trust_decision(&without_status)
        .expect("an indeterminate decision remains representable");
    let projected = reallyme_trust::TrustDecision::try_from(wire)
        .expect("admit an indeterminate protobuf receipt");
    assert_eq!(
        projected.outcome(),
        reallyme_trust::TrustDecisionOutcome::Indeterminate
    );
    assert_eq!(
        projected.failures(),
        &[reallyme_trust::TrustDecisionFailure::StatusUnavailable]
    );
    assert!(projected
        .evidence()
        .selected_path_certificate_sha256
        .is_empty());
    assert!(matches!(
        authorize_issuer_for_service(&without_status, &member, PURPOSE, selected),
        Err(TrustApiError::NotTrusted)
    ));
}

#[test]
fn signed_member_state_vector_rejects_changed_qeaa_service_content() {
    let fixture = AuthenticatedFixture::load(&ORIGINAL);
    let changed = MEMBER_STATE.replacen("Synthetic QEAA Issuer", "Unverified QEAA Issuer", 1);
    assert_ne!(MEMBER_STATE, changed);
    assert!(matches!(
        fixture.ingest_member(changed.as_bytes(), 1),
        Err(TrustApiError::InvalidSignature)
    ));
}

#[test]
fn signed_member_state_accepts_newer_publication_and_rejects_rollback() {
    let fixture = AuthenticatedFixture::load(&PUBLICATIONS);
    let first = fixture
        .ingest_member(FIRST_PUBLICATION, 0)
        .expect("authenticate sequence one");
    assert_eq!(first.list().sequence_number, 1);
    let second = fixture
        .ingest_member(SECOND_PUBLICATION, first.list().sequence_number)
        .expect("the same signed LOTL pointer must authenticate the successor");
    assert_eq!(second.list().sequence_number, 2);
    assert!(
        second.list().issue_date_time.unix_seconds() > first.list().issue_date_time.unix_seconds()
    );
    assert_eq!(first.list().next_update, second.list().next_update);
    assert_eq!(
        first.list().scheme_territory,
        second.list().scheme_territory
    );
    assert_eq!(
        first.signer_certificate_sha256(),
        second.signer_certificate_sha256()
    );
    assert_eq!(
        second.document_sha256(),
        sha256(SECOND_PUBLICATION).into_bytes()
    );
    assert_ne!(first.document_sha256(), second.document_sha256());

    let leaf = parse_cert_pem(PUBLICATION_QEAA_ISSUER)
        .expect("QEAA issuer certificate for both publications");
    let decision = fixture.evaluate_qeaa(&leaf, Some(&fixture.member_status));
    let selected = TrustedListServiceId::new(second.document_sha256(), 0, 1);
    let receipt = authorize_issuer_for_service(&decision, &second, PURPOSE, selected)
        .expect("the successor must retain the qualified service and key");
    assert_eq!(
        receipt.matched_spki_sha256(),
        sha256(&leaf.spki_der).into_bytes()
    );
    let previous = TrustedListServiceId::new(first.document_sha256(), 0, 1);
    assert!(matches!(
        authorize_issuer_for_service(&decision, &second, PURPOSE, previous),
        Err(TrustApiError::NotAuthorized)
    ));

    assert!(matches!(
        fixture.ingest_member(FIRST_PUBLICATION, second.list().sequence_number),
        Err(TrustApiError::TrustedList(TslError::SequenceRollback))
    ));
}

#[test]
fn signed_member_state_conflict_authenticates_with_same_sequence_and_signer() {
    let fixture = AuthenticatedFixture::load(&PUBLICATIONS);
    let retained = fixture
        .ingest_member(SECOND_PUBLICATION, 1)
        .expect("retain authenticated sequence two");
    let sequence = retained.list().sequence_number;
    let repeated = fixture
        .ingest_member(SECOND_PUBLICATION, sequence)
        .expect("authenticate the retained bytes again");
    assert_eq!(retained.document_sha256(), repeated.document_sha256());

    // The owning SSI verifier authenticates a list against a sequence floor.
    // Comparing its digest with the retained publication is the host's job.
    let conflict = fixture
        .ingest_member(CONFLICTING_PUBLICATION, sequence)
        .expect("the conflicting bytes must pass XMLDSig at the same sequence");
    assert_eq!(conflict.list().sequence_number, sequence);
    assert_eq!(
        retained.list().issue_date_time,
        conflict.list().issue_date_time
    );
    assert_eq!(retained.list().next_update, conflict.list().next_update);
    assert_eq!(
        retained.signer_certificate_sha256(),
        conflict.signer_certificate_sha256()
    );
    assert_eq!(
        conflict.document_sha256(),
        sha256(CONFLICTING_PUBLICATION).into_bytes()
    );
    assert_ne!(retained.document_sha256(), conflict.document_sha256());

    let retained_service = retained
        .list()
        .services()
        .nth(1)
        .expect("retained QEAA service");
    let conflict_service = conflict
        .list()
        .services()
        .nth(1)
        .expect("conflicting QEAA service");
    assert_eq!(
        retained_service.certificates_der(),
        conflict_service.certificates_der()
    );
    assert_eq!(retained_service.service_type, conflict_service.service_type);
    assert_ne!(
        retained_service.service_names,
        conflict_service.service_names
    );
}

#[test]
fn signed_lotl_authenticates_same_publication_at_its_own_pointer_url() {
    let primary = AuthenticatedFixture::load(&PUBLICATIONS);
    let alternate = AuthenticatedFixture::load(&ALTERNATE_PUBLICATIONS);
    assert_eq!(
        primary.parent.signer_certificate_sha256(),
        alternate.parent.signer_certificate_sha256()
    );
    assert_eq!(
        primary.parent.list().sequence_number,
        alternate.parent.list().sequence_number
    );
    assert_ne!(
        primary.parent.document_sha256(),
        alternate.parent.document_sha256()
    );

    let primary_publication = primary
        .ingest_member(SECOND_PUBLICATION, 1)
        .expect("authenticate the publication at its primary signed URL");
    let alternate_publication = alternate
        .ingest_member_at_url(SECOND_PUBLICATION, 1, ALTERNATE_MEMBER_STATE_URL)
        .expect("authenticate the same publication at its alternate signed URL");
    assert_eq!(
        primary_publication.signer_certificate_sha256(),
        alternate_publication.signer_certificate_sha256()
    );
    assert_eq!(
        primary_publication.document_sha256(),
        alternate_publication.document_sha256()
    );
    assert_eq!(
        alternate_publication.list().scheme_territory.as_deref(),
        Some("MT")
    );

    for (fixture, other_url) in [
        (&primary, ALTERNATE_MEMBER_STATE_URL),
        (&alternate, MEMBER_STATE_URL),
    ] {
        assert!(matches!(
            fixture.ingest_member_at_url(SECOND_PUBLICATION, 1, other_url),
            Err(TrustApiError::TrustedList(TslError::PointerPolicy(
                TslPointerPolicyFailure::TargetMetadataMismatch
            )))
        ));
    }
}
