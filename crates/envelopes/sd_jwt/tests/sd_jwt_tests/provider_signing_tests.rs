// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::claim_fixture;
use core::cell::Cell;

use reallyme_crypto::{core::CryptoError, signer::DispatchSigner};
use reallyme_jose::{jwt::JwtError, Signer};
use reallyme_sd_jwt::{
    build_key_binding_jwt_with_signer, issue_sd_jwt_with_disclosure_configuration,
    issue_sd_jwt_with_signer, read_unverified_sd_jwt_credential_selectors,
    serialize_sd_jwt_kb_compact, DecoyPolicy, KeyBindingJwtSignerOptions, SdJwtIssuerType,
};
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::IssueTypedSdJwt;
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::{
    DisclosureConfiguration, IssueSdJwtWithDisclosureConfiguration,
};
use reallyme_ssi_proto::upstream_failure::StackErrorSource;

use super::{
    build_key_binding_jwt, bytes_to_base64url, credential_policy, gen_ed25519, gen_p256,
    issue_sd_jwt, json, serialize_sd_jwt_compact, verify_sd_jwt, verify_sd_jwt_credential,
    AcceptCredentialStatus, Algorithm, DeterministicSaltSource, IdentityReason,
    KeyBindingJwtBuildOptions, KeyBindingVerificationOptions, SdJwtEnvelopeError,
    SdJwtIssuanceInput, SdJwtIssuancePolicy, SdJwtVerificationOptions, Value,
    MAX_SD_JWT_DISCLOSURE_BYTES, RECEIPT_ISSUER, RECEIPT_NOW, RECEIPT_VCT,
};

const EXPIRES_AT: u64 = RECEIPT_NOW + 600;
const VERIFIER_AUDIENCE: &str = "https://verifier.example";
const VERIFIER_NONCE: &str = "presentation-challenge-7";

struct RecordingSigner {
    provider: DispatchSigner,
    calls: Cell<usize>,
}

impl RecordingSigner {
    fn register(algorithm: Algorithm, private: Vec<u8>) -> Self {
        Self {
            provider: DispatchSigner::new(algorithm, private).expect("supported signer"),
            calls: Cell::new(0),
        }
    }
}

impl Signer for RecordingSigner {
    fn alg(&self) -> Algorithm {
        self.provider.alg()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .expect("test provider call count must fit"),
        );
        self.provider.sign(message)
    }
}

fn credential_claims(holder: &super::TestKey) -> Value {
    json!({
        "iss": RECEIPT_ISSUER,
        "vct": RECEIPT_VCT,
        "nbf": RECEIPT_NOW,
        "exp": EXPIRES_AT,
        "cnf": {"jwk": holder.jwk},
        "status": {"status_list": {"idx": 7, "uri": "https://issuer.example/status"}},
        "given_name": "Ada",
    })
}

#[test]
fn provider_issuance_preserves_ed25519_framing_and_disclosures() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let claims = credential_claims(&holder);
    let policy = SdJwtIssuancePolicy::default();
    let from_bytes = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: claim_fixture(claims.clone()),
            issuer_jwk: &issuer.jwk,
            issuer_private_key: &issuer.private,
            policy: policy.clone(),
        },
        &mut DeterministicSaltSource::new(),
    )
    .expect("issuance using issuer key bytes");
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let from_provider = issue_sd_jwt_with_signer(
        claim_fixture(claims.clone()),
        &issuer.jwk,
        &signer,
        &policy,
        &mut DeterministicSaltSource::new(),
    )
    .expect("issuance through provider");

    assert_eq!(signer.calls.get(), 1);
    assert_eq!(from_provider, from_bytes);
}

#[test]
fn provider_key_binding_preserves_bytes_and_verifies_the_presentation() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let mut claims = credential_claims(&holder);
    claims
        .as_object_mut()
        .expect("credential claims object")
        .insert("family_name".to_owned(), json!("Lovelace"));
    let issuer_signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let issued = issue_sd_jwt_with_signer(
        claim_fixture(claims.clone()),
        &issuer.jwk,
        &issuer_signer,
        &SdJwtIssuancePolicy::default(),
        &mut DeterministicSaltSource::new(),
    )
    .expect("provider-issued credential");
    let (selected, other) = issued.disclosures.split_first().expect("two disclosures");
    assert_eq!(other.len(), 1);
    let selected = core::slice::from_ref(selected);
    let from_bytes = build_key_binding_jwt(
        &issued.issuer_signed_jwt,
        selected,
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder.jwk,
            holder_private_key: &holder.private,
            audience: VERIFIER_AUDIENCE,
            nonce: VERIFIER_NONCE,
            issued_at_unix: RECEIPT_NOW,
        },
    )
    .expect("key binding using key bytes");
    let signer = RecordingSigner::register(Algorithm::Ed25519, holder.private);
    let from_provider = build_key_binding_jwt_with_signer(
        &issued.issuer_signed_jwt,
        selected,
        &KeyBindingJwtSignerOptions {
            holder_jwk: &holder.jwk,
            holder_signer: &signer,
            audience: VERIFIER_AUDIENCE,
            nonce: VERIFIER_NONCE,
            issued_at_unix: RECEIPT_NOW,
        },
    )
    .expect("key binding through provider");
    assert_eq!(from_provider, from_bytes);
    assert_eq!(signer.calls.get(), 1);

    let presentation =
        serialize_sd_jwt_kb_compact(&issued.issuer_signed_jwt, selected, &from_provider)
            .expect("presentation carrying the selected disclosure");
    let key_binding = KeyBindingVerificationOptions {
        holder_jwk: &holder.jwk,
        holder_public_key: &holder.public,
        expected_audience: VERIFIER_AUDIENCE,
        expected_nonce: VERIFIER_NONCE,
        now_unix: RECEIPT_NOW,
        max_future_iat_skew_seconds: 0,
        max_iat_age_seconds: 60,
    };
    let options = SdJwtVerificationOptions {
        require_key_binding: true,
        key_binding: Some(key_binding),
        ..SdJwtVerificationOptions::new(RECEIPT_NOW)
    };
    let verified = verify_sd_jwt(&presentation, &issuer.jwk, &issuer.public, &options)
        .expect("verify provider-bound presentation");
    assert_eq!(verified.disclosures(), selected);

    let different_disclosure =
        serialize_sd_jwt_kb_compact(&issued.issuer_signed_jwt, other, &from_provider)
            .expect("the same credential with a different valid disclosure");
    for (compact, key_binding) in [
        (different_disclosure.as_str(), key_binding),
        (
            presentation.as_str(),
            KeyBindingVerificationOptions {
                expected_audience: "https://other-verifier.example",
                ..key_binding
            },
        ),
        (
            presentation.as_str(),
            KeyBindingVerificationOptions {
                expected_nonce: "another-challenge",
                ..key_binding
            },
        ),
    ] {
        let error = verify_sd_jwt(
            compact,
            &issuer.jwk,
            &issuer.public,
            &SdJwtVerificationOptions {
                key_binding: Some(key_binding),
                ..options
            },
        )
        .expect_err("presentation binding must match the exact request and disclosures");
        assert_eq!(
            IdentityReason::from(error),
            IdentityReason::from(SdJwtEnvelopeError::InvalidKeyBindingJwt)
        );
    }
}

#[test]
fn key_binding_provider_rejects_an_invalid_context_and_a_different_key() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let issued = issue_sd_jwt_with_signer(
        claim_fixture(credential_claims(&holder)),
        &issuer.jwk,
        &RecordingSigner::register(Algorithm::Ed25519, issuer.private),
        &SdJwtIssuancePolicy::default(),
        &mut DeterministicSaltSource::new(),
    )
    .expect("provider-issued credential");
    let signer = RecordingSigner::register(Algorithm::Ed25519, gen_ed25519().private);
    let mut options = KeyBindingJwtSignerOptions {
        holder_jwk: &holder.jwk,
        holder_signer: &signer,
        audience: VERIFIER_AUDIENCE,
        nonce: "",
        issued_at_unix: RECEIPT_NOW,
    };
    let error = build_key_binding_jwt_with_signer(&issued.issuer_signed_jwt, &[], &options)
        .expect_err("empty verifier challenge must fail before signing");
    assert_eq!(error, SdJwtEnvelopeError::InvalidKeyBindingJwt);
    assert_eq!(signer.calls.get(), 0);

    options.nonce = VERIFIER_NONCE;
    let error = build_key_binding_jwt_with_signer(&issued.issuer_signed_jwt, &[], &options)
        .expect_err("the signer must control the declared holder key");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(SdJwtEnvelopeError::InvalidKeyBindingJwt)
    );
    assert_eq!(signer.calls.get(), 1);
}

#[test]
fn provider_issued_credential_rejects_tampering_wrong_holder_and_expiry() {
    let issuer = gen_p256();
    let holder = gen_ed25519();
    let claims = credential_claims(&holder);
    let signer = RecordingSigner::register(Algorithm::P256, issuer.private);
    let issued = issue_sd_jwt_with_signer(
        claim_fixture(claims.clone()),
        &issuer.jwk,
        &signer,
        &SdJwtIssuancePolicy::default(),
        &mut DeterministicSaltSource::new(),
    )
    .expect("provider-issued credential");

    let selectors = read_unverified_sd_jwt_credential_selectors(&issued.compact)
        .expect("routing selectors from issued credential");
    assert_eq!(selectors.issuer(), RECEIPT_ISSUER);
    assert_eq!(selectors.credential_type(), RECEIPT_VCT);
    assert_eq!(selectors.key_id(), Some("test-p256-key"));
    assert_eq!(
        selectors
            .status()
            .map(serde_json::to_value)
            .transpose()
            .expect("serializable JSON fixture")
            .as_ref(),
        claims.get("status")
    );
    assert!(!format!("{selectors:?}").contains(RECEIPT_ISSUER));

    let status_verifier = AcceptCredentialStatus;
    let mut policy = credential_policy(&holder, RECEIPT_NOW);
    policy.clock_skew_seconds = 0;
    policy.require_exp = true;
    policy.require_status = true;
    policy.status_verifier = Some(&status_verifier);
    let verified = verify_sd_jwt_credential(&issued.compact, &issuer.jwk, &issuer.public, &policy)
        .expect("verify provider-issued credential");
    assert_eq!(
        &serde_json::to_value(verified.resolved_payload()).expect("serializable JSON fixture"),
        &claims
    );
    assert_eq!(verified.holder_binding().public_key(), &holder.public);

    let wrong_holder = gen_ed25519();
    let wrong_holder_policy = reallyme_sd_jwt::SdJwtCredentialVerificationPolicy {
        expected_holder_jwk: &wrong_holder.jwk,
        expected_holder_public_key: &wrong_holder.public,
        ..policy
    };
    assert_eq!(
        verify_sd_jwt_credential(
            &issued.compact,
            &issuer.jwk,
            &issuer.public,
            &wrong_holder_policy
        )
        .expect_err("reject a different holder"),
        SdJwtEnvelopeError::ReceiptHolderBindingMismatch,
    );

    let tampered_disclosure = reallyme_sd_jwt::create_object_property_disclosure(
        "AAAAAAAAAAAAAAAAAAAAAA",
        "given_name",
        claim_fixture(json!("Mallory")),
    )
    .expect("syntactically valid replacement disclosure");
    let tampered = serialize_sd_jwt_compact(
        &issued.issuer_signed_jwt,
        &[tampered_disclosure.encoded().to_owned()],
    )
    .expect("frame tampered credential");
    assert_eq!(
        verify_sd_jwt_credential(&tampered, &issuer.jwk, &issuer.public, &policy)
            .expect_err("reject unbound disclosure"),
        SdJwtEnvelopeError::UnmatchedDisclosure,
    );
    policy.now_unix = EXPIRES_AT;
    assert_eq!(
        verify_sd_jwt_credential(&issued.compact, &issuer.jwk, &issuer.public, &policy)
            .expect_err("expiration is exclusive"),
        SdJwtEnvelopeError::ReceiptExpired,
    );
}

#[test]
fn provider_issuance_rejects_a_signing_key_or_algorithm_mismatch() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    for (signer, expected_calls, expected_error) in [
        (
            RecordingSigner::register(Algorithm::Ed25519, gen_ed25519().private),
            1,
            JwtError::SigningKeyMismatch,
        ),
        (
            RecordingSigner::register(Algorithm::P256, gen_p256().private),
            0,
            JwtError::AlgorithmMismatch,
        ),
    ] {
        let error = issue_sd_jwt_with_signer(
            claim_fixture(credential_claims(&holder)),
            &issuer.jwk,
            &signer,
            &SdJwtIssuancePolicy::default(),
            &mut DeterministicSaltSource::new(),
        )
        .expect_err("the provider must sign with the declared key and algorithm");
        assert_eq!(
            error.upstream_failure(),
            SdJwtEnvelopeError::from(expected_error).upstream_failure()
        );
        assert_eq!(signer.calls.get(), expected_calls);
    }
}

#[test]
fn provider_failure_and_malformed_signature_return_typed_errors() {
    struct Provider(Option<CryptoError>);

    impl Signer for Provider {
        fn alg(&self) -> Algorithm {
            Algorithm::Ed25519
        }

        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, CryptoError> {
            match self.0 {
                Some(error) => Err(error),
                None => Ok(vec![0]),
            }
        }
    }

    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    for (provider, expected_error) in [
        (
            Provider(Some(CryptoError::PROVIDER_UNAVAILABLE)),
            JwtError::Crypto,
        ),
        (Provider(None), JwtError::InvalidSignature),
    ] {
        let error = issue_sd_jwt_with_signer(
            claim_fixture(credential_claims(&holder)),
            &issuer.jwk,
            &provider,
            &SdJwtIssuancePolicy::default(),
            &mut DeterministicSaltSource::new(),
        )
        .expect_err("an unavailable provider or malformed signature must fail issuance");
        assert_eq!(error, SdJwtEnvelopeError::from(expected_error));
    }
}

#[test]
fn oversized_disclosure_does_not_reach_the_provider() {
    let issuer = gen_ed25519();
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let claims = json!({
        "iss": RECEIPT_ISSUER,
        "vct": RECEIPT_VCT,
        "given_name": "x".repeat(MAX_SD_JWT_DISCLOSURE_BYTES),
    });
    let error = issue_sd_jwt_with_signer(
        claim_fixture(claims.clone()),
        &issuer.jwk,
        &signer,
        &SdJwtIssuancePolicy::default(),
        &mut DeterministicSaltSource::new(),
    )
    .expect_err("oversized disclosure");
    assert_eq!(error, SdJwtEnvelopeError::DisclosureTooLarge);
    assert_eq!(signer.calls.get(), 0);
}

#[test]
fn selectors_reject_ambiguous_or_malformed_json_and_oversized_identifiers() {
    let header = bytes_to_base64url(br#"{"kid":"issuer-key"}"#);
    for payload in [
        br#"{"iss":"issuer","\u0069ss":"other-issuer","vct":"example-type"}"#.as_slice(),
        br#"{"iss":"issuer","vct":"example-type","status":"not-an-object"}"#,
        br#"{"iss":"issuer"}"#,
        br#"{"iss":"issuer","vct":null}"#,
        br#"{"iss":"issuer","vct":"example-type"}[]"#,
    ] {
        let compact = format!("{header}.{}.c2ln~", bytes_to_base64url(payload));
        let error = read_unverified_sd_jwt_credential_selectors(&compact)
            .expect_err("reject invalid selectors");
        assert_eq!(
            IdentityReason::from(error),
            IdentityReason::from(SdJwtEnvelopeError::InvalidIssuerJwt)
        );
    }

    let oversized = json!({
        "iss": "x".repeat(reallyme_sd_jwt::MAX_SD_JWT_EXPECTED_CLAIM_BYTES + 1),
        "vct": "example-type",
    });
    let compact = format!(
        "{header}.{}.c2ln~",
        bytes_to_base64url(oversized.to_string().as_bytes())
    );
    assert_eq!(
        read_unverified_sd_jwt_credential_selectors(&compact).expect_err("issuer selector length"),
        SdJwtEnvelopeError::InvalidIssuerJwt,
    );
}

#[test]
fn configured_issuance_keeps_always_disclosed_claims_in_the_signed_payload() {
    let issuer = gen_ed25519();
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let configuration = DisclosureConfiguration::default()
        .with_selectively_disclosable(vec!["/name".into()])
        .with_always_disclosed(vec!["/issuer_data".into(), "/vct".into()])
        .with_never_disclosed(vec!["/local_reference".into()]);
    let mut types = reallyme_sd_jwt::SdJwtVcTypeClaims::default().with_vct("org.example.profile");
    types.aka_vcts.push("org.example.base".into());
    let request = IssueSdJwtWithDisclosureConfiguration::default()
        .with_claims_json(br#"{"iss":"https://issuer.example","issuer_data":{"country":"GB"},"name":"Ada","local_reference":"unissued"}"#.to_vec())
        .with_disclosure(configuration);
    let request = IssueTypedSdJwt::default()
        .with_issuance(request)
        .with_credential_types(types);
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&request).expect("generated JSON"));
    let decoded: IssueTypedSdJwt =
        serde_json::from_slice(encoded.as_slice()).expect("decode generated JSON");
    let issued = reallyme_sd_jwt::issue_typed_sd_jwt(
        &decoded,
        &issuer.jwk,
        &signer,
        SdJwtIssuerType::DigitalCredentialSdJwt,
        DecoyPolicy::none(),
        &mut DeterministicSaltSource::new(),
    )
    .expect("configured issuance");
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(
        serde_json::to_value(&issued.issuer_payload)
            .expect("serializable JSON fixture")
            .get("issuer_data"),
        Some(&json!({"country":"GB"}))
    );
    assert_eq!(
        serde_json::to_value(&issued.issuer_payload)
            .expect("serializable JSON fixture")
            .get("vct"),
        Some(&json!("org.example.profile"))
    );
    assert!(issued.issuer_payload.get("name").is_none());
    assert!(issued.issuer_payload.get("local_reference").is_none());
    assert_eq!(
        serde_json::to_value(&issued.issuer_payload)
            .expect("serializable JSON fixture")
            .get("aka_vcts"),
        Some(&json!(["org.example.base"]))
    );

    let presentation =
        serialize_sd_jwt_compact(&issued.issuer_signed_jwt, &[]).expect("presentation");
    let options = SdJwtVerificationOptions::new(RECEIPT_NOW);
    let verified = verify_sd_jwt(&presentation, &issuer.jwk, &issuer.public, &options)
        .expect("signed clear-text presentation");
    assert_eq!(
        serde_json::to_value(verified.resolved_payload())
            .expect("serializable JSON fixture")
            .get("issuer_data"),
        Some(&json!({"country":"GB"}))
    );
    assert!(verified.resolved_payload().get("name").is_none());
}

#[test]
fn configured_issuance_preserves_exact_selective_paths_and_removes_never_disclosed_values() {
    let issuer = gen_ed25519();
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let configuration = DisclosureConfiguration::default()
        .with_selectively_disclosable(vec!["/details/address~1line".into(), "/history/1".into()])
        .with_always_disclosed(vec!["/details/address.line".into()])
        .with_never_disclosed(vec!["/history/0".into(), "/local/identifier".into()]);
    let request = IssueSdJwtWithDisclosureConfiguration::default()
        .with_claims_json(br#"{"iss":"https://issuer.example","vct":"org.example.profile","details":{"address/line":"street","address.line":"verified"},"history":["local-event","shareable-event"],"local":{"identifier":"unissued"}}"#.to_vec())
        .with_disclosure(configuration);
    let issued = issue_sd_jwt_with_disclosure_configuration(
        &request,
        &issuer.jwk,
        &signer,
        SdJwtIssuerType::DigitalCredentialSdJwt,
        DecoyPolicy::none(),
        &mut DeterministicSaltSource::new(),
    )
    .expect("configured issuance");

    assert_eq!(
        issued
            .records
            .iter()
            .map(|record| record.path.as_str())
            .collect::<Vec<_>>(),
        ["/details/address~1line", "/history/0"]
    );
    assert!(issued.issuer_payload.get("local").is_none());
    assert_eq!(
        serde_json::to_value(&issued.issuer_payload)
            .expect("serializable JSON fixture")
            .pointer("/details/address.line"),
        Some(&json!("verified"))
    );
    assert!(serde_json::to_value(&issued.issuer_payload)
        .expect("serializable JSON fixture")
        .pointer("/details/address~1line")
        .is_none());
    let options = SdJwtVerificationOptions::new(RECEIPT_NOW);
    let verified = verify_sd_jwt(&issued.compact, &issuer.jwk, &issuer.public, &options)
        .expect("verify all offered disclosures");
    assert_eq!(
        serde_json::to_value(verified.resolved_payload())
            .expect("serializable JSON fixture")
            .pointer("/details/address~1line"),
        Some(&json!("street"))
    );
    assert_eq!(
        serde_json::to_value(verified.resolved_payload())
            .expect("serializable JSON fixture")
            .get("history"),
        Some(&json!(["shareable-event"]))
    );
    assert!(verified.resolved_payload().get("local").is_none());
}

#[test]
fn configured_issuance_rejects_invalid_or_unsafe_disclosure_before_using_signer() {
    let issuer = gen_ed25519();
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let sample = br#"{"vct":"org.example.profile","name":{"first":"Ada"}}"#;
    let protected_holder = br#"{"vct":"org.example.profile","cnf":{"kid":"local-key"}}"#;
    for (claims, config, expected) in [
        (
            sample.as_slice(),
            DisclosureConfiguration::default()
                .with_selectively_disclosable(vec!["/name".into()])
                .with_never_disclosed(vec!["/name/first".into()]),
            SdJwtEnvelopeError::InvalidIssuanceInput,
        ),
        (
            sample.as_slice(),
            DisclosureConfiguration::default()
                .with_always_disclosed(vec!["/name".into()])
                .with_never_disclosed(vec!["/name".into()]),
            SdJwtEnvelopeError::InvalidIssuanceInput,
        ),
        (
            sample.as_slice(),
            DisclosureConfiguration::default()
                .with_selectively_disclosable(vec!["/name~2bad".into()]),
            SdJwtEnvelopeError::InvalidIssuanceInput,
        ),
        (
            sample.as_slice(),
            DisclosureConfiguration::default()
                .with_always_disclosed(vec!["/something_absent".into()]),
            SdJwtEnvelopeError::DisclosurePathNotFound,
        ),
        (
            protected_holder.as_slice(),
            DisclosureConfiguration::default().with_never_disclosed(vec!["/cnf".into()]),
            SdJwtEnvelopeError::NonSelectivelyDisclosableClaim,
        ),
        (
            protected_holder.as_slice(),
            DisclosureConfiguration::default()
                .with_selectively_disclosable(vec!["/cnf/kid".into()]),
            SdJwtEnvelopeError::NonSelectivelyDisclosableClaim,
        ),
        (
            br#"{"vct":"org.example.profile","name":"Ada","name":"Jane"}"#.as_slice(),
            DisclosureConfiguration::default().with_always_disclosed(vec!["/name".into()]),
            SdJwtEnvelopeError::InvalidIssuanceInput,
        ),
        (
            sample.as_slice(),
            DisclosureConfiguration::default()
                .with_always_disclosed(vec!["/name/first".into()])
                .with_never_disclosed(vec!["/absent".into()]),
            SdJwtEnvelopeError::DisclosurePathNotFound,
        ),
    ] {
        let request = IssueSdJwtWithDisclosureConfiguration::default()
            .with_claims_json(claims.to_vec())
            .with_disclosure(config);
        assert_eq!(
            issue_sd_jwt_with_disclosure_configuration(
                &request,
                &issuer.jwk,
                &signer,
                SdJwtIssuerType::DigitalCredentialSdJwt,
                DecoyPolicy::none(),
                &mut DeterministicSaltSource::new(),
            )
            .expect_err("invalid disclosure configuration"),
            expected
        );
    }
    assert_eq!(signer.calls.get(), 0);
}

#[test]
fn configured_issuance_limits_paths_and_rejects_unknown_policy_fields() {
    assert!(serde_json::from_slice::<DisclosureConfiguration>(
        br#"{"alwaysDisclosed":["/name"],"neverDiscosled":["/private"]}"#
    )
    .is_err());

    let issuer = gen_ed25519();
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    let too_many = (0..=reallyme_sd_jwt::MAX_REQUESTED_SD_JWT_PATHS)
        .map(|index| format!("/attribute{index}").into())
        .collect::<Vec<_>>();
    let request = IssueSdJwtWithDisclosureConfiguration::default()
        .with_claims_json(br#"{"vct":"test"}"#.to_vec())
        .with_disclosure(DisclosureConfiguration::default().with_never_disclosed(too_many));
    assert_eq!(
        issue_sd_jwt_with_disclosure_configuration(
            &request,
            &issuer.jwk,
            &signer,
            SdJwtIssuerType::DigitalCredentialSdJwt,
            DecoyPolicy::none(),
            &mut DeterministicSaltSource::new(),
        )
        .expect_err("configuration exceeds path limit"),
        SdJwtEnvelopeError::InvalidIssuanceInput
    );
    assert_eq!(signer.calls.get(), 0);
}

#[test]
fn typed_issuance_rejects_competing_types_and_disclosure_before_signing() {
    let issuer = gen_ed25519();
    let signer = RecordingSigner::register(Algorithm::Ed25519, issuer.private);
    // An incomplete typed operation must never fall back to legacy issuance.
    for request in [
        IssueTypedSdJwt::default(),
        IssueTypedSdJwt::default().with_issuance(IssueSdJwtWithDisclosureConfiguration::default()),
        IssueTypedSdJwt::default().with_credential_types(
            reallyme_sd_jwt::SdJwtVcTypeClaims::default().with_vct("urn:pid"),
        ),
    ] {
        assert_eq!(
            reallyme_sd_jwt::issue_typed_sd_jwt(
                &request,
                &issuer.jwk,
                &signer,
                SdJwtIssuerType::DigitalCredentialSdJwt,
                DecoyPolicy::none(),
                &mut DeterministicSaltSource::new(),
            )
            .expect_err("incomplete typed request"),
            SdJwtEnvelopeError::InvalidIssuanceInput
        );
    }
    for (claims, alias, path) in [
        (br#"{"vct":"urn:pid"}"#.as_slice(), "urn:alias", None),
        (br#"{"aka_vcts":[]}"#.as_slice(), "urn:alias", None),
        (b"{}".as_slice(), "urn:pid", None),
        (b"{}".as_slice(), "urn:alias", Some("/aka_vcts")),
        (b"{}".as_slice(), "urn:alias", Some("/aka_vcts/0")),
    ] {
        let mut types = reallyme_sd_jwt::SdJwtVcTypeClaims::default().with_vct("urn:pid");
        types.aka_vcts.push(alias.into());
        let mut rules = DisclosureConfiguration::default();
        if let Some(path) = path {
            rules.selectively_disclosable.push(path.into());
        }
        let request = IssueSdJwtWithDisclosureConfiguration::default()
            .with_claims_json(claims.to_vec())
            .with_disclosure(rules);
        let request = IssueTypedSdJwt::default()
            .with_issuance(request)
            .with_credential_types(types);
        assert!(reallyme_sd_jwt::issue_typed_sd_jwt(
            &request,
            &issuer.jwk,
            &signer,
            SdJwtIssuerType::DigitalCredentialSdJwt,
            DecoyPolicy::none(),
            &mut DeterministicSaltSource::new(),
        )
        .is_err());
    }
    assert_eq!(signer.calls.get(), 0);
}
