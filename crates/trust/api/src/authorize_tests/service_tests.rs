// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Message, MessageView};
use identity_trust_tsl_core::{
    parse_tsl_xml, TrustServiceStatus, TrustServiceType, MAX_TSL_PROVIDERS, MAX_TSL_SERVICES,
};
use reallyme_ssi_proto::generated::proto::identity::trust::v1 as trust_pb;
use reallyme_trust_core::{TrustPolicyId, TrustPurpose};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::{
    authorize_test_chain_in_list, ca_issued_decision, ca_qc_service, history_row, issued_leaf,
    provider, qualification_and_additional_info_extensions,
    qualification_and_website_and_seal_extensions, scoped_trust_decision_at, trusted_list_document,
    trusted_list_with_services, TestAuthenticatedList, AUTHENTICATED_DOCUMENT_SHA256,
};
use crate::authorize::{
    authorize_issuer_for_service, authorize_validated_chain_in_list, CreationDeviceRequirement,
    EffectiveServiceState, TrustedListServiceId, TrustedListServiceProtoError,
};
use crate::{AuthorizationPurpose, TrustApiError};

#[test]
fn distinct_asi_entries_for_one_key_remain_separate_and_wsa_authorizes() {
    let website = qualification_and_additional_info_extensions(
        r#"<sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement"/><sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForWSA"/>"#,
        "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForWebSiteAuthentication",
    );
    let signature = qualification_and_additional_info_extensions(
        r#"<sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement"/><sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESig"/>"#,
        "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures",
    );
    let services = format!(
        "{}{}",
        ca_qc_service("Website", "granted", &website, "2025-01-01T00:00:00Z"),
        ca_qc_service(
            "Electronic signature",
            "granted",
            &signature,
            "2025-01-01T00:00:00Z"
        )
    );
    let tsl = trusted_list_with_services(&services);
    assert_eq!(tsl.services().count(), 2);

    let decision = ca_issued_decision(issued_leaf());
    let purpose = AuthorizationPurpose::QwacTlsServer;
    authorize_test_chain_in_list(&decision, &tsl, purpose).unwrap();

    let mut services = tsl.services();
    let website_service = services.next().unwrap();
    let signature_service = services.next().unwrap();
    let matched = authorize_validated_chain_in_list(
        &decision.chain,
        decision.evaluated_at,
        &tsl,
        purpose,
        CreationDeviceRequirement::None,
        Some(website_service),
    )
    .unwrap();
    assert!(core::ptr::eq(
        matched.certificate,
        decision.chain.certs.get(1).unwrap()
    ));
    assert!(matches!(
        matched.state,
        EffectiveServiceState::Current(service) if core::ptr::eq(service, website_service)
    ));
    assert!(matches!(
        authorize_validated_chain_in_list(
            &decision.chain,
            decision.evaluated_at,
            &tsl,
            purpose,
            CreationDeviceRequirement::None,
            Some(signature_service),
        ),
        Err(TrustApiError::ServiceTypeMismatch)
    ));
}

#[test]
fn withdrawn_website_scope_is_not_masked_by_granted_sibling_service() {
    let website = qualification_and_additional_info_extensions(
        r#"<sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement"/><sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForWSA"/>"#,
        "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForWebSiteAuthentication",
    );
    let website_and_seal = qualification_and_website_and_seal_extensions(
        r#"<sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement"/><sie:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForWSA"/>"#,
    );
    let services = format!(
        "{}{}",
        ca_qc_service(
            "Withdrawn website",
            "withdrawn",
            &website,
            "2025-01-01T00:00:00Z"
        ),
        ca_qc_service(
            "Granted website and seal",
            "granted",
            &website_and_seal,
            "2025-01-01T00:00:00Z"
        )
    );
    let tsl = trusted_list_with_services(&services);
    let decision = ca_issued_decision(issued_leaf());

    assert!(matches!(
        authorize_test_chain_in_list(&decision, &tsl, AuthorizationPurpose::QwacTlsServer)
            .unwrap_err(),
        TrustApiError::ServiceNotActive
    ));
    assert!(matches!(
        authorize_validated_chain_in_list(
            &decision.chain,
            decision.evaluated_at,
            &tsl,
            AuthorizationPurpose::QwacTlsServer,
            CreationDeviceRequirement::None,
            Some(tsl.services().nth(1).unwrap()),
        ),
        Err(TrustApiError::ServiceNotActive)
    ));
}

#[test]
fn authorize_issuer_for_service_binds_the_authenticated_row_and_history_interval() {
    const GRANTED_FROM: &str = "2026-11-05T00:00:00.987654321Z";
    const WITHDRAWN_FROM: &str = "2026-11-15T00:00:00.125000001Z";
    let leaf = issued_leaf();
    let der_base64 = reallyme_codec::base64::bytes_to_base64(&leaf.der);
    let ski_base64 =
        reallyme_codec::base64::bytes_to_base64(&leaf.rfc5280_method_one_key_identifier().unwrap());
    let historical = history_row(
        "granted",
        GRANTED_FROM,
        &format!("<DigitalId><X509SKI>{ski_base64}</X509SKI></DigitalId>"),
    );
    let services = format!(
        r#"<TSPService><ServiceInformation><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/EAA/Q</ServiceTypeIdentifier><ServiceName><Name xml:lang="en">Attestation</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509Certificate>{der_base64}</X509Certificate></DigitalId></ServiceDigitalIdentity><ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn</ServiceStatus><StatusStartingTime>{WITHDRAWN_FROM}</StatusStartingTime></ServiceInformation><ServiceHistory>{historical}</ServiceHistory></TSPService>"#,
    );
    let xml = trusted_list_document(&provider(&services))
        .replace("2026-01-01T00:00:00Z", "2026-11-01T00:00:00Z")
        .replace("2026-02-01T00:00:00Z", "2026-12-01T00:00:00Z");
    let authenticated = TestAuthenticatedList(parse_tsl_xml(&xml).unwrap());
    let service = TrustedListServiceId::new(AUTHENTICATED_DOCUMENT_SHA256, 0, 0);
    let purpose = AuthorizationPurpose::QeaaIssuer;
    let start = OffsetDateTime::parse(GRANTED_FROM, &Rfc3339).unwrap();
    let end = OffsetDateTime::parse(WITHDRAWN_FROM, &Rfc3339).unwrap();
    let expected_key = reallyme_crypto::sha2::digest(&leaf.spki_der).into_bytes();
    let decision =
        |at| scoped_trust_decision_at(TrustPurpose::QeaaIssuer, TrustPolicyId::EuQeaaV1, at);

    for at in [start, end - time::Duration::NANOSECOND] {
        let authorization =
            authorize_issuer_for_service(&decision(at), &authenticated, purpose, service).unwrap();
        assert_eq!(authorization.service(), service);
        assert_eq!(
            authorization.service_type(),
            &TrustServiceType::QualifiedElectronicAttestation
        );
        assert_eq!(authorization.status(), &TrustServiceStatus::Granted);
        assert_eq!(
            authorization.effective_from().unix_seconds(),
            start.unix_timestamp()
        );
        let exclusive = authorization.effective_until().unwrap();
        assert_eq!(exclusive.unix_seconds(), end.unix_timestamp());
        assert_eq!(exclusive.nanosecond(), end.nanosecond());
        assert_eq!(authorization.evaluated_at(), at);
        assert_eq!(authorization.matched_spki_sha256(), expected_key);
        assert_eq!(authorization.purpose(), purpose);

        let receipt = trust_pb::TrustedListServiceAuthorization::try_from(&authorization).unwrap();
        let wire = receipt.encode_to_vec();
        let decoded = trust_pb::TrustedListServiceAuthorization::decode_from_slice(&wire).unwrap();
        assert_eq!(decoded, receipt);
        assert_eq!(
            TrustedListServiceId::try_from(decoded.service.as_option().unwrap()),
            Ok(service)
        );
        assert_eq!(decoded.matched_spki_sha256.as_slice(), expected_key);
        assert_eq!(
            decoded.purpose,
            buffa::EnumValue::from(
                trust_pb::AuthorizationPurpose::AUTHORIZATION_PURPOSE_QEAA_ISSUER
            )
        );
        assert_eq!(
            decoded.service_type_uri.as_str(),
            "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q"
        );
        assert_eq!(
            decoded.service_status_uri.as_str(),
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
        );
        let evaluated = decoded.evaluated_at.as_option().unwrap();
        assert_eq!(evaluated.seconds, at.unix_timestamp());
        assert_eq!(evaluated.nanos, i32::try_from(at.nanosecond()).unwrap());
        let json = serde_json::to_value(&decoded).unwrap();
        assert_eq!(
            json.get("effectiveFrom")
                .and_then(serde_json::Value::as_str),
            Some(GRANTED_FROM)
        );
        assert_eq!(
            json.get("effectiveUntil")
                .and_then(serde_json::Value::as_str),
            Some(WITHDRAWN_FROM)
        );
        assert_eq!(
            serde_json::from_value::<trust_pb::TrustedListServiceAuthorization>(json).unwrap(),
            decoded
        );
    }

    assert!(matches!(
        authorize_issuer_for_service(&decision(end), &authenticated, purpose, service),
        Err(TrustApiError::ServiceNotActive)
    ));
    assert!(matches!(
        authorize_issuer_for_service(
            &decision(start - time::Duration::NANOSECOND),
            &authenticated,
            purpose,
            service,
        ),
        Err(TrustApiError::NotAuthorized)
    ));
    for incorrect in [
        TrustedListServiceId::new([0x54; 32], 0, 0),
        TrustedListServiceId::new(AUTHENTICATED_DOCUMENT_SHA256, 1, 0),
        TrustedListServiceId::new(AUTHENTICATED_DOCUMENT_SHA256, 0, 1),
    ] {
        assert!(matches!(
            authorize_issuer_for_service(&decision(start), &authenticated, purpose, incorrect),
            Err(TrustApiError::NotAuthorized)
        ));
    }

    let current_xml = xml
        .replace(
            &format!("<ServiceHistory>{historical}</ServiceHistory>"),
            "",
        )
        .replace("/Svcstatus/withdrawn", "/Svcstatus/granted");
    let current = TestAuthenticatedList(parse_tsl_xml(&current_xml).unwrap());
    let authorization =
        authorize_issuer_for_service(&decision(end), &current, purpose, service).unwrap();
    let receipt = trust_pb::TrustedListServiceAuthorization::try_from(&authorization).unwrap();
    assert!(receipt.effective_until.as_option().is_none());
}

#[test]
fn trusted_list_service_reference_preserves_zero_ordinals_in_generated_formats() {
    let id = TrustedListServiceId::new(AUTHENTICATED_DOCUMENT_SHA256, 0, 0);
    let reference = trust_pb::TrustedListServiceReference::try_from(id).unwrap();
    let bytes = reference.encode_to_vec();
    let view = trust_pb::TrustedListServiceReferenceView::decode_view(&bytes).unwrap();
    assert_eq!(view.provider_index, Some(0));
    assert_eq!(view.service_index, Some(0));
    assert_eq!(TrustedListServiceId::try_from(&view), Ok(id));

    let json = serde_json::to_value(&reference).unwrap();
    assert_eq!(
        json.get("providerIndex")
            .and_then(serde_json::Value::as_str),
        Some("0")
    );
    assert_eq!(
        json.get("serviceIndex").and_then(serde_json::Value::as_str),
        Some("0")
    );
    let decoded = serde_json::from_value::<trust_pb::TrustedListServiceReference>(json).unwrap();
    assert_eq!(TrustedListServiceId::try_from(&decoded), Ok(id));
}

#[test]
fn trusted_list_service_reference_rejects_missing_and_out_of_range_fields() {
    use TrustedListServiceProtoError as Error;

    for (digest, provider, service, error) in [
        (vec![], Some(0), Some(0), Error::InvalidDocumentSha256),
        (vec![9; 31], Some(0), Some(0), Error::InvalidDocumentSha256),
        (vec![9; 33], Some(0), Some(0), Error::InvalidDocumentSha256),
        (
            AUTHENTICATED_DOCUMENT_SHA256.to_vec(),
            None,
            Some(0),
            Error::MissingProviderIndex,
        ),
        (
            AUTHENTICATED_DOCUMENT_SHA256.to_vec(),
            Some(0),
            None,
            Error::MissingServiceIndex,
        ),
        (
            AUTHENTICATED_DOCUMENT_SHA256.to_vec(),
            Some(u64::try_from(MAX_TSL_PROVIDERS).unwrap()),
            Some(0),
            Error::ProviderIndexOutOfRange,
        ),
        (
            AUTHENTICATED_DOCUMENT_SHA256.to_vec(),
            Some(0),
            Some(u64::try_from(MAX_TSL_SERVICES).unwrap()),
            Error::ServiceIndexOutOfRange,
        ),
        (
            AUTHENTICATED_DOCUMENT_SHA256.to_vec(),
            Some(u64::from(u32::MAX).checked_add(1).unwrap()),
            Some(0),
            Error::ProviderIndexOutOfRange,
        ),
        (
            AUTHENTICATED_DOCUMENT_SHA256.to_vec(),
            Some(0),
            Some(u64::from(u32::MAX).checked_add(1).unwrap()),
            Error::ServiceIndexOutOfRange,
        ),
    ] {
        let mut message =
            trust_pb::TrustedListServiceReference::default().with_document_sha256(digest);
        message.provider_index = provider;
        message.service_index = service;
        let wire = message.encode_to_vec();
        let owned = trust_pb::TrustedListServiceReference::decode_from_slice(&wire).unwrap();
        let view = trust_pb::TrustedListServiceReferenceView::decode_view(&wire).unwrap();
        assert_eq!(TrustedListServiceId::try_from(&owned), Err(error));
        assert_eq!(TrustedListServiceId::try_from(&view), Err(error));
    }
}
