// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(feature = "native", feature = "xmlsec-ffi"))]
#![allow(clippy::indexing_slicing)]

use envelopes_x509::{parse_cert_pem, policy::X509Policy, X509Certificate};
use identity_revocation_core::{StatusCheckError, StatusChecker};
use identity_trust_tsl_core::{
    parse_tsl_xml, validate_pointer_traversal, PointerTraversalContext, PointerTraversalPolicy,
    TslError, TslMediaType, TslPointerPolicyFailure,
};
use time::OffsetDateTime;

use crate::signer_profile::validate_tlso_signer_profile;
use crate::{TslSignatureAlgorithm, TslSignerProfileFailureReason};

use super::{
    verify_tsl_xml_openssl_from_authenticated_pointer, verify_tsl_xml_openssl_with_external_signer,
    AuthenticatedPointerVerification, TslOpenSslError, TslSignerAuthorizationEvidence,
    VerifiedTrustedList,
};

const SIGNED_TSL_XML: &str = include_str!("../../tests/fixtures/signed_tsl.xml");
const SIGNER_CERT_PEM: &[u8] = include_bytes!("../../tests/fixtures/cert.pem");
const TRUST_ROOT_CERT_PEM: &[u8] = include_bytes!("../../tests/fixtures/root-cert.pem");
const SIGNED_LOTL_XML: &str = include_str!("../../tests/fixtures/signed_lotl.xml");
const LOTL_SIGNER_CERT_PEM: &[u8] = include_bytes!("../../tests/fixtures/lotl-signer-cert.pem");
const LOTL_ROOT_CERT_PEM: &[u8] = include_bytes!("../../tests/fixtures/lotl-root-cert.pem");
const MEMBER_STATE_URL: &str = "https://example.test/mt.xml";

struct GoodStatus;

impl StatusChecker for GoodStatus {
    fn check(&self, _cert: &X509Certificate, _now_unix: u64) -> Result<(), StatusCheckError> {
        Ok(())
    }
}

fn verification_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed test time is valid")
}

fn signer() -> X509Certificate {
    parse_cert_pem(SIGNER_CERT_PEM).expect("fixture signer certificate is valid")
}

fn trust_root() -> X509Certificate {
    parse_cert_pem(TRUST_ROOT_CERT_PEM).expect("fixture trust-root certificate is valid")
}

fn eu_lotl_parent() -> VerifiedTrustedList {
    // The bootstrap signer is independent of the child signer authorized by
    // the signed pointer. Both projections must come from verified bytes.
    let signer = parse_cert_pem(LOTL_SIGNER_CERT_PEM).expect("fixture bootstrap signer");
    let root = parse_cert_pem(LOTL_ROOT_CERT_PEM).expect("fixture bootstrap root");
    verify_tsl_xml_openssl_with_external_signer(
        SIGNED_LOTL_XML,
        &[root],
        &signer,
        verification_time(),
        X509Policy::default(),
        &GoodStatus,
    )
    .expect("LOTL fixture signature and external signer must verify")
}

fn verify_child(
    parent: &VerifiedTrustedList,
    pointer_index: usize,
    fetched_url: &str,
    media_type: TslMediaType,
    xml: &str,
) -> Result<VerifiedTrustedList, TslOpenSslError> {
    let trust_root = trust_root();
    verify_tsl_xml_openssl_from_authenticated_pointer(AuthenticatedPointerVerification {
        parent,
        pointer_index,
        fetched_url,
        fetched_media_type: media_type,
        xml,
        trust_roots: core::slice::from_ref(&trust_root),
        now: verification_time(),
        policy: X509Policy::default(),
        status_checker: &GoodStatus,
    })
}

#[test]
fn accepts_an_authenticated_eu_lotl_pointer_at_the_traversal_budget() {
    let parent = eu_lotl_parent();
    let pointer = parent.list().pointers.first().expect("fixture pointer");
    let fetched_bytes = u64::try_from(SIGNED_TSL_XML.len()).expect("fixture size fits");
    let policy = PointerTraversalPolicy {
        max_depth: 1,
        max_documents: 1,
        max_total_bytes: fetched_bytes,
        require_https: true,
        allowed_origins: vec![pointer.url.origin().expect("fixture has a network origin")],
        allowed_media_types: vec![TslMediaType::EtsiTrustedListXml],
    };
    let context = PointerTraversalContext {
        depth: 1,
        documents_seen: 0,
        total_bytes_seen: 0,
        fetched_bytes,
        fetched_media_type: TslMediaType::EtsiTrustedListXml,
        target: &pointer.url,
        ancestor_urls: &[],
    };

    // Fetch limits and signer authorization are independent checks on the same child.
    assert_eq!(validate_pointer_traversal(&context, &policy), Ok(()));
    let child = verify_child(
        &parent,
        0,
        pointer.url.as_str(),
        context.fetched_media_type,
        SIGNED_TSL_XML,
    )
    .expect("the admitted child must verify against the authenticated EU LOTL pointer");
    assert!(matches!(
        child.signer_authorization(),
        TslSignerAuthorizationEvidence::AuthenticatedPointerCertificate(_)
    ));
}

#[test]
fn valid_eu_lotl_pointer_applies_tlso_profile_and_exact_signer_binding() {
    let parent = eu_lotl_parent();
    let child = verify_child(
        &parent,
        0,
        MEMBER_STATE_URL,
        TslMediaType::EtsiTrustedListXml,
        SIGNED_TSL_XML,
    )
    .expect("the pointer metadata and signer fixture must bind");
    assert!(matches!(
        child.signer_authorization(),
        TslSignerAuthorizationEvidence::AuthenticatedPointerCertificate(_)
    ));
}

#[test]
fn pointer_tlso_profile_rejects_a_nonconforming_authenticated_signer() {
    let parent = eu_lotl_parent();
    let child = parse_tsl_xml(SIGNED_TSL_XML).expect("signed child fixture must parse");
    let mut nonconforming_signer = signer();
    nonconforming_signer.key_usage = None;

    assert!(matches!(
        validate_tlso_signer_profile(
            &nonconforming_signer,
            &child,
            &[&parent],
            verification_time(),
            TslSignatureAlgorithm::RsaSha256,
        ),
        Err(TslOpenSslError::SignerProfile(
            TslSignerProfileFailureReason::MissingKeyUsage
        ))
    ));
}

#[test]
fn pointer_rejects_invalid_index_url_and_media_type() {
    let parent = eu_lotl_parent();
    assert!(matches!(
        verify_child(
            &parent,
            1,
            MEMBER_STATE_URL,
            TslMediaType::EtsiTrustedListXml,
            "not XML",
        ),
        Err(TslOpenSslError::TrustedList(TslError::PointerPolicy(
            TslPointerPolicyFailure::TargetMetadataMismatch
        )))
    ));
    assert!(matches!(
        verify_child(
            &parent,
            0,
            "https://other.example/list.xml",
            TslMediaType::EtsiTrustedListXml,
            "not XML",
        ),
        Err(TslOpenSslError::TrustedList(TslError::PointerPolicy(
            TslPointerPolicyFailure::TargetMetadataMismatch
        )))
    ));
    assert!(matches!(
        verify_child(
            &parent,
            0,
            MEMBER_STATE_URL,
            TslMediaType::Unsupported,
            SIGNED_TSL_XML,
        ),
        Err(TslOpenSslError::TrustedList(TslError::PointerPolicy(
            TslPointerPolicyFailure::TargetMetadataMismatch
        )))
    ));
}

#[test]
fn pointer_rechecks_eu_lotl_freshness_before_parsing_child_bytes() {
    let parent = eu_lotl_parent();
    let trust_root = trust_root();
    let deadline = parent.list().next_update.expect("fixture has a deadline");
    let at_parent_deadline =
        OffsetDateTime::from_unix_timestamp(deadline.unix_seconds()).expect("fixture deadline");
    let result =
        verify_tsl_xml_openssl_from_authenticated_pointer(AuthenticatedPointerVerification {
            parent: &parent,
            pointer_index: 0,
            fetched_url: MEMBER_STATE_URL,
            fetched_media_type: TslMediaType::EtsiTrustedListXml,
            xml: "not XML",
            trust_roots: core::slice::from_ref(&trust_root),
            now: at_parent_deadline,
            policy: X509Policy::default(),
            status_checker: &GoodStatus,
        });
    assert!(matches!(result, Err(TslOpenSslError::ExpiredTrustedList)));
}

#[test]
fn pointer_rejects_empty_pointer_set_and_missing_signer_identity() {
    let mut empty = eu_lotl_parent();
    empty.list.pointers.clear();
    assert!(matches!(
        verify_child(
            &empty,
            0,
            MEMBER_STATE_URL,
            TslMediaType::EtsiTrustedListXml,
            "not XML",
        ),
        Err(TslOpenSslError::TrustedList(TslError::PointerPolicy(
            TslPointerPolicyFailure::TargetMetadataMismatch
        )))
    ));

    let mut no_signer = eu_lotl_parent();
    assert!(!no_signer.list.pointers.is_empty());
    for pointer in &mut no_signer.list.pointers {
        pointer.digital_identities.clear();
    }
    assert!(matches!(
        verify_child(
            &no_signer,
            0,
            MEMBER_STATE_URL,
            TslMediaType::EtsiTrustedListXml,
            SIGNED_TSL_XML,
        ),
        Err(TslOpenSslError::TrustedList(TslError::PointerPolicy(
            TslPointerPolicyFailure::TargetMetadataMismatch
        )))
    ));
}
