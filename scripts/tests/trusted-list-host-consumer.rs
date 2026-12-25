// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(test)]

#[cfg(feature = "xmlsec-ffi")]
use identity_credential_trust_api::TrustedListPolicyErrorReason;
#[cfg(feature = "xmlsec-ffi")]
use identity_credential_trust_api::tsl::{
    TrustedListPointerIngestion, TslMediaType, ingest_trusted_list_from_authenticated_pointer,
};
use identity_credential_trust_api::{TrustApiError, TrustedListAnchors, ingest_eu_trusted_list};
use reallyme_revocation::{StatusCheckError, StatusChecker};
use reallyme_trust_x509::{X509Certificate, parse_cert_pem};
use time::OffsetDateTime;

const XML: &str = include_str!("fixtures/signed_tsl.xml");
const SIGNER_PEM: &[u8] = include_bytes!("fixtures/cert.pem");
const ROOT_PEM: &[u8] = include_bytes!("fixtures/root-cert.pem");
const WITHIN_PUBLICATION_WINDOW: i64 = 1_800_000_000;
#[cfg(feature = "xmlsec-ffi")]
const NEXT_UPDATE: i64 = 1_806_195_600;

// Status evidence is supplied by the host. The fixtures model a signer with
// good status at the evaluation time, independent of the machine clock.
struct FixtureStatus;

impl StatusChecker for FixtureStatus {
    fn check(&self, _cert: &X509Certificate, _now_unix: u64) -> Result<(), StatusCheckError> {
        Ok(())
    }
}

struct Fixtures {
    signer: X509Certificate,
    #[cfg(feature = "xmlsec-ffi")]
    root: X509Certificate,
    anchors: TrustedListAnchors,
    now: OffsetDateTime,
}

fn fixtures() -> Fixtures {
    let signer = parse_cert_pem(SIGNER_PEM).expect("signer fixture must parse");
    let root = parse_cert_pem(ROOT_PEM).expect("anchor fixture must parse");
    let anchors = TrustedListAnchors::new(vec![root.clone()]).expect("configured anchor");
    let now = OffsetDateTime::from_unix_timestamp(WITHIN_PUBLICATION_WINDOW).expect("fixture time");
    Fixtures {
        signer,
        #[cfg(feature = "xmlsec-ffi")]
        root,
        anchors,
        now,
    }
}

#[cfg(not(feature = "xmlsec-ffi"))]
#[test]
fn native_without_xmlsec_fails_closed() {
    let Fixtures {
        signer,
        anchors,
        now,
        ..
    } = fixtures();
    assert!(matches!(
        ingest_eu_trusted_list(XML.as_bytes(), &anchors, &signer, 0, now, &FixtureStatus),
        Err(TrustApiError::BackendFailure)
    ));
}

#[cfg(feature = "xmlsec-ffi")]
#[test]
fn authenticates_signed_input_with_configured_authority_and_freshness() {
    let Fixtures {
        signer,
        anchors,
        now,
        ..
    } = fixtures();
    let verified =
        ingest_eu_trusted_list(XML.as_bytes(), &anchors, &signer, 1, now, &FixtureStatus)
            .expect("the configured signer must authenticate the fresh list");
    assert_eq!(verified.list().name, "MT:Test Trusted List");
    assert_eq!(verified.list().sequence_number, 1);
    assert!(verified.signer_trust().evidence().source.is_some());
}

#[cfg(feature = "xmlsec-ffi")]
#[test]
fn authenticates_the_lotl_and_its_member_state_list_with_the_host_api() {
    let Fixtures { anchors, now, .. } = fixtures();
    let bootstrap_signer = parse_cert_pem(include_bytes!("fixtures/lotl-signer-cert.pem"))
        .expect("configured LOTL bootstrap signer");
    let bootstrap_root = parse_cert_pem(include_bytes!("fixtures/lotl-root-cert.pem"))
        .expect("configured LOTL bootstrap root");
    let bootstrap_anchors =
        TrustedListAnchors::new(vec![bootstrap_root]).expect("configured LOTL anchors");
    let parent = ingest_eu_trusted_list(
        include_bytes!("fixtures/signed_lotl.xml"),
        &bootstrap_anchors,
        &bootstrap_signer,
        4,
        now,
        &FixtureStatus,
    )
    .expect("configured bootstrap signer must authenticate the LOTL");
    assert_eq!(parent.list().scheme_territory.as_deref(), Some("EU"));
    assert_eq!(parent.list().sequence_number, 4);

    let pointer = parent
        .list()
        .pointers
        .first()
        .expect("signed Member State pointer");
    assert_eq!(pointer.url.as_str(), "https://example.test/mt.xml");
    let ingest_child = |sequence| {
        ingest_trusted_list_from_authenticated_pointer(TrustedListPointerIngestion {
            parent: &parent,
            pointer_index: 0,
            fetched_url: pointer.url.as_str(),
            fetched_media_type: TslMediaType::EtsiTrustedListXml,
            xml: XML.as_bytes(),
            trust_anchors: &anchors,
            last_accepted_sequence_number: sequence,
            now,
            status_checker: &FixtureStatus,
        })
    };
    let child = ingest_child(1).expect("signed pointer must authenticate the Member State list");
    assert_eq!(child.list().scheme_territory.as_deref(), Some("MT"));
    assert_eq!(child.list().sequence_number, 1);
    assert!(child.signer_trust().evidence().source.is_some());
    assert!(matches!(
        ingest_child(2),
        Err(TrustApiError::TrustedList(_))
    ));
}

#[cfg(feature = "xmlsec-ffi")]
#[test]
fn rejects_a_signer_outside_the_configured_authority() {
    let Fixtures {
        root, anchors, now, ..
    } = fixtures();
    assert!(matches!(
        ingest_eu_trusted_list(XML.as_bytes(), &anchors, &root, 0, now, &FixtureStatus),
        Err(TrustApiError::TrustedListPolicy(
            TrustedListPolicyErrorReason::ExternalSignerCertificateMismatch
        ))
    ));
}

#[cfg(feature = "xmlsec-ffi")]
#[test]
fn rejects_a_signed_list_at_its_next_update() {
    let Fixtures {
        signer, anchors, ..
    } = fixtures();
    let deadline = OffsetDateTime::from_unix_timestamp(NEXT_UPDATE).expect("fixture deadline");
    assert!(matches!(
        ingest_eu_trusted_list(
            XML.as_bytes(),
            &anchors,
            &signer,
            1,
            deadline,
            &FixtureStatus
        ),
        Err(TrustApiError::TrustedListPolicy(
            TrustedListPolicyErrorReason::Expired
        ))
    ));
}

#[cfg(feature = "xmlsec-ffi")]
#[test]
fn rejects_changes_to_authenticated_list_content() {
    let Fixtures {
        signer,
        anchors,
        now,
        ..
    } = fixtures();
    let tampered = XML.replacen("Test Trusted List", "Other Trusted List", 1);
    assert_ne!(tampered, XML);
    assert!(matches!(
        ingest_eu_trusted_list(
            tampered.as_bytes(),
            &anchors,
            &signer,
            1,
            now,
            &FixtureStatus
        ),
        Err(TrustApiError::InvalidSignature)
    ));
}
