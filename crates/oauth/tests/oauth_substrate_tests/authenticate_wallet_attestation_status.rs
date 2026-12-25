// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_crypto::p256::{
    p256_ecdsa_der_to_jose_signature, p256_ecdsa_jose_signature_to_der, public_key_from_spki_der,
    sign_p256_sha256_message_low_s_der, verify_p256_sha256_message_der_interoperable,
};
use reallyme_crypto::sha2::digest;
use reallyme_openid_oauth::validation::MAX_COMPACT_JWT_BYTES;
use reallyme_openid_oauth::{
    authenticate_wallet_attestation_status_reference, WalletAttestationStatusVerifier,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::proto::identity::trust::v1::AuthenticateWalletAttestationStatusReferenceRequest;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    attestation_signer, attestation_trust_decision_for_scope, decode_compact_jwt, json,
    sign_compact_jwt, test_client_instance_jwk, validate_attestation_client_authentication,
    AttestationClientAuthentication, AttestationClientAuthenticationValidationContext,
    AttestationPopRequest, Cell, CompactJwt, JwtSigner, OauthError, Reason, TestP256Key,
    TestSigner, TestVerifier, TrustOutcome, TrustPolicyId, TrustPurpose, Value,
    WalletAttestationTrustEvidence, MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS,
};

const NOW: i64 = 1_700_000_000;
const TECHNICAL_EXPIRY: i64 = NOW - 1;
const MAINTENANCE_DEADLINE: i64 = NOW + 10;
const TRUST_SOURCE: [u8; 32] = [7; 32];
const MAX_TRUST_AGE: i64 = 30;
const STATUS_URI: &str = "https://status.example/wia?partition=public";
const STATUS_INDEX: u64 = 0;

// P-256 generator point in DER SubjectPublicKeyInfo, corresponding to scalar 1.
const TEST_SIGNER_SPKI: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li_hp_m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q";

struct ProviderSigner;

impl JwtSigner for ProviderSigner {
    fn algorithm(&self) -> &str {
        "ES256"
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, OauthError> {
        let mut scalar = Zeroizing::new([0; 32]);
        scalar[31] = 1;
        let failed = OauthError::new(Reason::SigningFailed);
        let der_signature =
            sign_p256_sha256_message_low_s_der(scalar.as_ref(), input).map_err(|_| failed)?;
        p256_ecdsa_der_to_jose_signature(&der_signature)
            .map(|signature| signature.to_vec())
            .map_err(|_| failed)
    }
}

struct ProviderVerifier {
    evaluated_at: i64,
    requested_time: Cell<Option<i64>>,
    substitute_jwt: Option<CompactJwt>,
}

impl ProviderVerifier {
    fn new(evaluated_at: i64) -> Self {
        Self {
            evaluated_at,
            requested_time: Cell::new(None),
            substitute_jwt: None,
        }
    }
}

impl WalletAttestationStatusVerifier for ProviderVerifier {
    fn verify_wallet_attestation_for_status(
        &self,
        jwt: &CompactJwt,
        evaluated_at_unix: i64,
    ) -> Result<WalletAttestationTrustEvidence, OauthError> {
        self.requested_time.set(Some(evaluated_at_unix));
        let spki = provider_spki()?;
        let verification_failed = OauthError::new(Reason::VerificationFailed);
        let (input, _) = jwt.signing_parts()?;
        let (_, _, signature): (LegacyJsonValue, LegacyJsonValue, Vec<u8>) =
            decode_compact_jwt(jwt)?;
        let signature =
            p256_ecdsa_jose_signature_to_der(&signature).map_err(|_| verification_failed)?;
        let public_key = public_key_from_spki_der(&spki).map_err(|_| verification_failed)?;
        verify_p256_sha256_message_der_interoperable(&signature, input.as_bytes(), &public_key)
            .map_err(|_| verification_failed)?;

        let invalid_receipt = OauthError::new(Reason::InvalidAttestationReceipt);
        let evaluated_at =
            OffsetDateTime::from_unix_timestamp(self.evaluated_at).map_err(|_| invalid_receipt)?;
        let valid_until = OffsetDateTime::from_unix_timestamp(MAINTENANCE_DEADLINE + 60)
            .map_err(|_| invalid_receipt)?;
        let mut signer = attestation_signer(valid_until);
        signer.spki_der.clone_from(&spki);
        let decision = attestation_trust_decision_for_scope(
            TrustOutcome::Trusted,
            evaluated_at,
            signer,
            TrustPurpose::WalletAttestationIssuer,
            TrustPolicyId::WalletAttestationIssuerV1,
        );
        WalletAttestationTrustEvidence::from_trust_decision(
            &decision,
            self.substitute_jwt.as_ref().unwrap_or(jwt),
            &spki,
        )
    }
}

fn provider_spki() -> Result<Vec<u8>, OauthError> {
    base64url_to_bytes(TEST_SIGNER_SPKI)
        .map_err(|_| OauthError::new(Reason::InvalidAttestationReceipt))
}

fn request(
    jwt: &CompactJwt,
    now: i64,
) -> Result<AuthenticateWalletAttestationStatusReferenceRequest, OauthError> {
    Ok(
        AuthenticateWalletAttestationStatusReferenceRequest::default()
            .with_compact_client_attestation(jwt.as_str().as_bytes().to_vec())
            .with_expected_trust_source_id(TRUST_SOURCE.to_vec())
            .with_expected_signer_spki_sha256(digest(&provider_spki()?).as_bytes().to_vec())
            .with_evaluated_at_unix(now)
            .with_max_trust_evidence_age_seconds(MAX_TRUST_AGE),
    )
}

fn status_claim() -> Value {
    json!({
        "exp": MAINTENANCE_DEADLINE,
        "status": {"status_list": {"idx": STATUS_INDEX, "uri": STATUS_URI}}
    })
}

fn signed_wia(status: Option<Value>) -> Result<CompactJwt, OauthError> {
    let mut claims = json!({
        "sub": "wallet-client",
        "iat": TECHNICAL_EXPIRY - 60,
        "exp": TECHNICAL_EXPIRY,
        "cnf": {"jwk": test_client_instance_jwk(TestP256Key::Secondary)}
    });
    if let Some(status) = status {
        claims["client_status"] = status;
    }
    sign_compact_jwt(
        &LegacyJsonValue::from_json_value(
            &json!({"typ": "oauth-client-attestation+jwt", "alg": "ES256"}),
        ),
        &LegacyJsonValue::from_json_value(&claims),
        &ProviderSigner,
    )
}

fn assert_reason<T>(result: Result<T, OauthError>, reason: Reason) {
    assert_eq!(result.err().map(|error| error.reason()), Some(reason));
}

#[test]
fn generated_status_request_authenticates_signed_reference_after_technical_expiry(
) -> Result<(), OauthError> {
    let jwt = signed_wia(Some(status_claim()))?;
    let verifier = ProviderVerifier::new(NOW);
    let input = request(&jwt, NOW)?;
    let encoded = Zeroizing::new(input.encode_to_vec());
    let decoded =
        AuthenticateWalletAttestationStatusReferenceRequest::decode_from_slice(encoded.as_slice())
            .map_err(|_| OauthError::new(Reason::InvalidWalletAttestationStatusRequest))?;
    let receipt = authenticate_wallet_attestation_status_reference(&decoded, &verifier)?;
    assert_eq!(verifier.requested_time.get(), Some(NOW));
    assert_eq!(receipt.evaluated_at_unix(), NOW);
    assert_eq!(receipt.status().uri(), STATUS_URI);
    assert_eq!(receipt.status().index(), STATUS_INDEX);
    assert_eq!(receipt.status().expires_at(), MAINTENANCE_DEADLINE);
    let trust = receipt.trust_evidence();
    assert_eq!(
        trust.client_attestation_sha256(),
        digest(jwt.as_str().as_bytes()).as_bytes()
    );
    assert_eq!(
        trust.signer_spki_sha256(),
        digest(&provider_spki()?).as_bytes()
    );
    assert_eq!(
        trust
            .decision_evidence()
            .source
            .map(|source| source.source_id),
        Some(TRUST_SOURCE)
    );
    assert_eq!(trust.valid_until_unix(), NOW + MAX_TRUST_AGE);

    let pop = AttestationPopRequest {
        audience: "https://as.example".to_owned(),
        jti: "status-only".to_owned(),
        iat: NOW,
        challenge: None,
    }
    .sign(&TestSigner)?;
    let authentication =
        AttestationClientAuthentication::new(jwt.as_str().to_owned(), pop.as_str().to_owned())?;
    let oauth = TestVerifier::new();
    let result = validate_attestation_client_authentication(
        &authentication,
        &AttestationClientAuthenticationValidationContext {
            expected_audience: "https://as.example".to_owned(),
            expected_client_id: "wallet-client".to_owned(),
            expected_challenge: None,
            earliest_iat: NOW - 1,
            latest_iat: NOW + 1,
            current_time: NOW,
            max_trust_evidence_age_seconds: MAX_TRUST_AGE,
        },
        &oauth,
    );
    assert_reason(result, Reason::InvalidClientAttestation);
    assert!(!oauth.pop_signature_checked.get());
    assert!(!oauth.replay_checked.get());
    assert_eq!(oauth.verified_status_index.get(), None);
    Ok(())
}

#[test]
fn status_reference_checks_exact_maintenance_deadline_and_trust_freshness() -> Result<(), OauthError>
{
    let jwt = signed_wia(Some(status_claim()))?;
    let verifier = ProviderVerifier::new(NOW);
    authenticate_wallet_attestation_status_reference(
        &request(&jwt, MAINTENANCE_DEADLINE - 1)?,
        &verifier,
    )?;
    for current_time in [MAINTENANCE_DEADLINE, MAINTENANCE_DEADLINE + 1] {
        assert_reason(
            authenticate_wallet_attestation_status_reference(
                &request(&jwt, current_time)?,
                &verifier,
            ),
            Reason::WalletAttestationStatusMaintenanceExpired,
        );
    }
    for (evaluated_at, cause) in [
        (
            NOW - MAX_TRUST_AGE - 1,
            Reason::AttestationTrustEvidenceStale,
        ),
        (NOW + 1, Reason::AttestationTrustEvidenceFutureIssued),
    ] {
        assert_reason(
            authenticate_wallet_attestation_status_reference(
                &request(&jwt, NOW)?,
                &ProviderVerifier::new(evaluated_at),
            ),
            cause,
        );
    }
    Ok(())
}

#[test]
fn status_reference_rejects_provider_and_token_substitution() -> Result<(), OauthError> {
    let jwt = signed_wia(Some(status_claim()))?;
    let verifier = ProviderVerifier::new(NOW);
    let input = request(&jwt, NOW)?;
    for input in [
        input.clone().with_expected_trust_source_id(vec![9; 32]),
        input.clone().with_expected_signer_spki_sha256(vec![9; 32]),
    ] {
        assert_reason(
            authenticate_wallet_attestation_status_reference(&input, &verifier),
            Reason::WalletAttestationStatusProviderMismatch,
        );
    }

    let mut other_status = status_claim();
    other_status["status"]["status_list"]["idx"] = json!(1);
    let other_jwt = signed_wia(Some(other_status))?;
    let (other_input, _) = other_jwt.signing_parts()?;
    let (_, signature) = jwt.signing_parts()?;
    let tampered = CompactJwt::new(format!("{other_input}.{signature}"))?;
    assert_reason(
        authenticate_wallet_attestation_status_reference(&request(&tampered, NOW)?, &verifier),
        Reason::VerificationFailed,
    );

    let verifier = ProviderVerifier {
        substitute_jwt: Some(other_jwt),
        ..verifier
    };
    assert_reason(
        authenticate_wallet_attestation_status_reference(&input, &verifier),
        Reason::InvalidAttestationReceipt,
    );
    Ok(())
}

#[test]
fn status_reference_rejects_missing_and_malformed_signed_locators() -> Result<(), OauthError> {
    let verifier = ProviderVerifier::new(NOW);
    for (status, cause) in [
        (None, Reason::WalletAttestationStatusReferenceMissing),
        (Some(Value::Null), Reason::InvalidClientAttestation),
        (
            Some(
                json!({"exp": MAINTENANCE_DEADLINE, "status": {"status_list": {"uri": STATUS_URI}}}),
            ),
            Reason::InvalidClientAttestation,
        ),
        (
            Some(
                json!({"exp": MAINTENANCE_DEADLINE, "status": {"status_list": {"idx": 0, "uri": "http://status.example/wia"}}}),
            ),
            Reason::InvalidClientAttestation,
        ),
        (
            Some(
                json!({"exp": MAINTENANCE_DEADLINE, "status": {"identifier_list": {"id": "example", "uri": STATUS_URI}}}),
            ),
            Reason::InvalidClientAttestation,
        ),
    ] {
        let jwt = signed_wia(status)?;
        assert_reason(
            authenticate_wallet_attestation_status_reference(&request(&jwt, NOW)?, &verifier),
            cause,
        );
    }
    Ok(())
}

#[test]
fn status_reference_rejects_invalid_generated_input_before_provider_verification(
) -> Result<(), OauthError> {
    let jwt = signed_wia(Some(status_claim()))?;
    let input = request(&jwt, NOW)?;
    let verifier = ProviderVerifier::new(NOW);
    for input in [
        AuthenticateWalletAttestationStatusReferenceRequest::default(),
        input.clone().with_expected_trust_source_id(vec![7; 31]),
        input.clone().with_expected_signer_spki_sha256(vec![7; 33]),
        input.clone().with_compact_client_attestation(vec![0xff]),
        input
            .clone()
            .with_compact_client_attestation(vec![b'a'; MAX_COMPACT_JWT_BYTES + 1]),
        input.clone().with_evaluated_at_unix(0),
        input.clone().with_max_trust_evidence_age_seconds(0),
        input.with_max_trust_evidence_age_seconds(MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS + 1),
    ] {
        assert_reason(
            authenticate_wallet_attestation_status_reference(&input, &verifier),
            Reason::InvalidWalletAttestationStatusRequest,
        );
    }
    assert_eq!(verifier.requested_time.get(), None);
    Ok(())
}
