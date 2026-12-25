// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cell::Cell;

use buffa::Message;
use envelopes_x509::{
    certificate_subject_public_key_info, SubjectPublicKeyAlgorithm, X509Certificate,
};
use identity_credential_status_core::{
    verify_token_status_list_jwt, TokenStatusListFreshnessPolicy, TokenStatusValue,
};
use identity_revocation_core::{StatusCheckError, StatusChecker};
use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_sd_jwt::{
    verify_sd_jwt_credential_with_x5c, SdJwtCredentialStatusVerifier,
    SdJwtCredentialVerificationPolicy, SdJwtDisclosurePathComponent, SdJwtEnvelopeError,
};
use reallyme_trust::{
    project_trust_decision, CertificatePosition, CertificateStatus, CertificateStatusEvidence,
    TrustDecision, TrustDecisionOutcome, TrustPolicyId, TrustPurpose,
};

use zeroize::Zeroizing;

use super::{
    authorize_issuer_for_service, parse_cert_pem, sha256, trust_pb, AuthenticatedFixture,
    ListFixtures, TrustOutcome, TrustedListServiceId, PURPOSE,
};

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../tsl-openssl/tests/fixtures/service-authorization/p256-sd-jwt/",
            $name
        ))
    };
}

const LISTS: ListFixtures = ListFixtures {
    lotl: vector!("lotl.xml"),
    lotl_root: vector!("lotl-root.pem"),
    lotl_signer: vector!("lotl-signer.pem"),
    lotl_crl: vector!("lotl.crl.der"),
    member_root: vector!("member-state-root.pem"),
    member_crl: vector!("member-state.crl.der"),
};
const ISSUER: &str = "https://issuer.example.test/qeaa";
const VCT: &str = "urn:example:synthetic:qeaa";
const STATUS_URI: &str = "https://issuer.example.test/qeaa/status/1";

struct CountedStatus<'a> {
    checker: &'a dyn StatusChecker,
    calls: Cell<usize>,
}

impl StatusChecker for CountedStatus<'_> {
    fn check(&self, cert: &X509Certificate, now_unix: u64) -> Result<(), StatusCheckError> {
        self.calls.set(self.calls.get().saturating_add(1));
        self.checker.check(cert, now_unix)
    }
}

struct FixtureStatus<'a> {
    jwt: &'a str,
    key: &'a [u8],
}

impl SdJwtCredentialStatusVerifier for FixtureStatus<'_> {
    fn verify_status(
        &self,
        status: &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue,
        now_unix: u64,
    ) -> Result<(), SdJwtEnvelopeError> {
        let denied = || SdJwtEnvelopeError::CredentialStatusNotVerified;
        let reference = status.get("status_list").ok_or_else(denied)?;
        if reference
            .get("uri")
            .and_then(reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::as_str)
            != Some(STATUS_URI)
            || reference
                .get("idx")
                .and_then(reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::as_u64)
                != Some(0)
        {
            return Err(denied());
        }
        let jwk = Jwk::Ec(
            p256_public_key_to_jwk(
                self.key,
                JwkOptions {
                    alg: true,
                    use_sig: true,
                    kid: None,
                    ..JwkOptions::default()
                },
            )
            .map_err(|_| denied())?,
        );
        let list = verify_token_status_list_jwt(
            self.jwt,
            &jwk,
            self.key,
            STATUS_URI,
            now_unix,
            TokenStatusListFreshnessPolicy::default(),
        )
        .map_err(|_| denied())?;
        match list.status(0) {
            Ok(TokenStatusValue::Valid) => Ok(()),
            _ => Err(denied()),
        }
    }
}

#[test]
fn signed_es256_credential_uses_the_exact_authorized_qeaa_leaf() {
    let fixture = AuthenticatedFixture::load(&LISTS);
    let member = fixture
        .ingest_member(vector!("member-state.xml"), 0)
        .expect("authenticate Member State list through the signed LOTL pointer");
    let leaf = parse_cert_pem(vector!("qeaa-issuer.pem")).expect("parse P-256 fixture leaf");
    let status_checks = CountedStatus {
        checker: &fixture.member_status,
        calls: Cell::new(0),
    };
    let decision = fixture.evaluate_qeaa(&leaf, Some(&status_checks));
    assert_eq!(decision.outcome(), TrustOutcome::Trusted);
    let wire = project_trust_decision(&decision).expect("project the sealed certificate decision");
    let service = TrustedListServiceId::new(member.document_sha256(), 0, 1);
    let authorization = authorize_issuer_for_service(&decision, &member, PURPOSE, service)
        .expect("authorize the exact signed QEAA service row");
    assert_eq!(authorization.service(), service);
    assert_eq!(authorization.evaluated_at(), fixture.now);
    assert_eq!(
        authorization.matched_spki_sha256(),
        *sha256(&leaf.spki_der).as_bytes()
    );
    assert_eq!(status_checks.calls.get(), 1);

    let encoded = Zeroizing::new(wire.encode_to_vec());
    let decoded = trust_pb::TrustDecision::decode(&mut encoded.as_slice())
        .expect("decode the canonical wire receipt");
    let receipt = TrustDecision::try_from(decoded).expect("validate the transported receipt");
    assert_eq!(receipt.outcome(), TrustDecisionOutcome::Trusted);
    assert!(receipt.failures().is_empty());
    let evidence = receipt.evidence();
    assert_eq!(evidence.purpose, TrustPurpose::QeaaIssuer);
    assert_eq!(evidence.policy_id, TrustPolicyId::EuQeaaV1);
    assert_eq!(
        evidence.evaluated_at_unix,
        authorization.evaluated_at().unix_timestamp()
    );
    assert_eq!(
        evidence.selected_path_certificate_sha256,
        [
            *sha256(&leaf.der).as_bytes(),
            *sha256(&fixture.member_root.der).as_bytes(),
        ]
    );
    let source = evidence.source.expect("certificate trust source");
    assert_eq!(
        source.source_id,
        *sha256(&fixture.member_root.der).as_bytes()
    );
    assert_eq!(source.snapshot_id, fixture.member_status_sha256);
    assert_eq!(
        evidence.certificate_status,
        [
            CertificateStatusEvidence {
                position: CertificatePosition::Leaf,
                status: CertificateStatus::Good
            },
            CertificateStatusEvidence {
                position: CertificatePosition::TrustAnchor,
                status: CertificateStatus::Exempt
            },
        ]
    );

    let key = certificate_subject_public_key_info(&leaf.der).expect("read certified key");
    assert_eq!(key.algorithm, SubjectPublicKeyAlgorithm::P256);
    let issuer_digest = evidence
        .selected_path_certificate_sha256
        .first()
        .expect("verified leaf");
    let resolve_leaf = |chain: &[Vec<u8>]| match chain {
        [candidate] if sha256(candidate).as_bytes() == issuer_digest => {
            Some(key.public_key.to_vec())
        }
        _ => None,
    };
    let holder = vector!("holder-public-key.sec1");
    let holder_jwk =
        Jwk::Ec(p256_public_key_to_jwk(holder, JwkOptions::default()).expect("holder JWK"));
    let now = u64::try_from(fixture.now.unix_timestamp()).expect("positive evaluation time");
    let mut policy = SdJwtCredentialVerificationPolicy::new(ISSUER, VCT, &holder_jwk, holder, now);
    let status = FixtureStatus {
        jwt: str::from_utf8(vector!("status-list.jwt")).expect("status list is UTF-8"),
        key: vector!("status-public-key.sec1"),
    };
    policy.clock_skew_seconds = 0;
    policy.issuer_accepted_typ_values = &["dc+sd-jwt"];
    policy.require_exp = true;
    policy.require_status = true;
    policy.status_verifier = Some(&status);
    let compact = str::from_utf8(vector!("qeaa-credential.sd-jwt")).expect("credential is UTF-8");

    let credential = verify_sd_jwt_credential_with_x5c(compact, &policy, resolve_leaf)
        .expect("verify the QEAA leaf signature, holder binding, disclosure and status");
    assert_eq!(credential.holder_binding().public_key(), holder);
    assert!(credential.issuer_payload().get("given_name").is_none());
    let mut disclosures = credential.authenticated_disclosures();
    let disclosure = disclosures.next().expect("one authenticated disclosure");
    assert!(matches!(
        disclosure.path().collect::<Vec<_>>().as_slice(),
        [SdJwtDisclosurePathComponent::Name("given_name")]
    ));
    assert_eq!(disclosure.value().as_str(), Some("Synthetic"));
    assert!(disclosures.next().is_none());

    assert!(matches!(
        verify_sd_jwt_credential_with_x5c(compact, &policy, |_| None),
        Err(SdJwtEnvelopeError::InvalidIssuerJwt)
    ));
    let wrong_status_key = FixtureStatus {
        key: holder,
        ..status
    };
    policy.status_verifier = Some(&wrong_status_key);
    assert!(matches!(
        verify_sd_jwt_credential_with_x5c(compact, &policy, resolve_leaf),
        Err(SdJwtEnvelopeError::CredentialStatusNotVerified)
    ));
}
