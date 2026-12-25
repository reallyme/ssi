// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use buffa::Message;
use reallyme_credential::committed::issue::{issue_credential, IssueResult, SaltRng};
use reallyme_credential::{
    credential_envelope_hash, sign_credential_envelope,
    validate_credential_envelope_with_claims_command, CredentialValidationPolicy,
    CredentialVerificationContext, DispatchCredentialIssuerSigner,
    DispatchCredentialIssuerVerifier,
};
use reallyme_credential_claims::{
    build_claims_commitment, ClaimCommitmentBuildInput, ClaimDefinition, ClaimDisclosurePolicy,
    ClaimSaltSource, ClaimType, ClaimValue, ClaimsError, ClaimsRegistry, Signature,
    CLAIM_COMMITMENT_VALUE_ENCODING, ENCODING_JCS_UTF8, PLAIN_CLAIM_COMMITMENT_VALUE_ENCODING,
    TYPED_CLAIM_COMMITMENT_VALUE_ENCODING,
};
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::{
    claim_value::Kind, AuthenticatedClaimMap,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{base_input, ed25519_key_bytes, generate_keypair, CryptoAlgorithm, VcError};

struct FixedSalt;
impl SaltRng for FixedSalt {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), VcError> {
        out.fill(7);
        Ok(())
    }
}

impl ClaimSaltSource for FixedSalt {
    fn fill_salt(&mut self, _path: &str, out: &mut [u8]) -> Result<(), ClaimsError> {
        out.fill(7);
        Ok(())
    }
}

#[test]
fn signed_encoding_separates_identical_openings_and_legacy_withholds_values() {
    fn assert_wipes<T: ZeroizeOnDrop>() {}
    assert_wipes::<AuthenticatedClaimMap>();

    let (public_key, private_key) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();
    let verification_key = ed25519_key_bytes("did:test:issuer#key-1", public_key.clone());
    let signer = DispatchCredentialIssuerSigner {
        private_key: &private_key,
        verification_key: &verification_key,
    };
    let verifier = DispatchCredentialIssuerVerifier {
        public_key: &public_key,
        expected_verification_key: &verification_key,
    };
    let issue_plain = || {
        let mut input = base_input();
        input.issuer_verification_key = verification_key.clone();
        issue_credential(
            input,
            &BTreeMap::from([(
                "example".to_owned(),
                serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
                    serde_json::json!({"t":"boolean", "v":true}),
                )
                .unwrap(),
            )]),
            CryptoAlgorithm::Ed25519,
            &private_key,
            &mut FixedSalt,
        )
        .unwrap()
    };
    let validate = |issued: IssueResult, now_unix| {
        validate_credential_envelope_with_claims_command(
            issued.envelope,
            Some(&issued.subject_bundle),
            Some(&verifier),
            CredentialVerificationContext {
                now_unix,
                audience: None,
                nonce: None,
            },
            CredentialValidationPolicy {
                require_status: false,
                ..Default::default()
            },
            Vec::new(),
        )
        .unwrap()
    };

    let plain = issue_plain();
    assert_eq!(
        plain.envelope.claims_commitment.value_encoding,
        PLAIN_CLAIM_COMMITMENT_VALUE_ENCODING
    );
    let opened_plain = plain.subject_bundle.claims.first().unwrap();
    assert_eq!(opened_plain.value, br#"{"t":"boolean","v":true}"#);
    let plain_root = plain.envelope.claims_commitment.merkle_root.clone();
    let (report, plain_values) = validate(plain, 1_750_000_000);
    assert!(report.valid);
    let plain_values = plain_values.unwrap();
    let claim = plain_values.claims.first().unwrap();
    assert_eq!(claim.claim_path.as_str(), "/claims/example");
    assert!(matches!(
        claim.value.as_option().unwrap().kind.as_ref(),
        Some(Kind::ObjectValue(_))
    ));

    let mut typed = issue_plain();
    let registry = ClaimsRegistry {
        claimset_id: typed.envelope.claims_commitment.claimset_id.clone(),
        claims: BTreeMap::from([(
            "example".to_owned(),
            ClaimDefinition {
                claim_id: "example".to_owned(),
                claim_type: ClaimType::Boolean,
                encoding: ENCODING_JCS_UTF8.to_owned(),
                disclosure: ClaimDisclosurePolicy {
                    allow_reveal: false,
                    predicates: Vec::new(),
                },
            },
        )]),
    };
    let payload = ClaimValue::Object(BTreeMap::from([(
        "example".to_owned(),
        ClaimValue::Boolean(true),
    )]));
    let built = build_claims_commitment(
        ClaimCommitmentBuildInput {
            registry: &registry,
            payload: &payload,
            holder_key: typed.subject_bundle.holder_key.clone(),
            envelope_hash: typed.subject_bundle.envelope_hash.clone(),
            issuer_signature: copy_signature(&typed.subject_bundle.issuer_signature),
            limits: typed.envelope.claims_commitment.limits,
            domain_tags: typed.envelope.claims_commitment.domain_tags.clone(),
        },
        &mut FixedSalt,
    )
    .unwrap();
    assert_eq!(
        built.commitment.value_encoding,
        TYPED_CLAIM_COMMITMENT_VALUE_ENCODING
    );
    assert_eq!(built.commitment.merkle_root, plain_root);
    typed.envelope.claims_commitment = built.commitment;
    typed.subject_bundle = built.bundle;
    resign(&mut typed, &signer);
    let (report, typed_values) = validate(typed, 1_750_000_000);
    assert!(report.valid);
    let typed_values = typed_values.unwrap();
    let encoded = Zeroizing::new(typed_values.encode_to_vec());
    let decoded = AuthenticatedClaimMap::decode_from_slice(encoded.as_slice()).unwrap();
    assert_eq!(typed_values, decoded);
    let claim = decoded.claims.first().unwrap();
    assert!(matches!(
        claim.value.as_option().unwrap().kind.as_ref(),
        Some(Kind::BooleanValue(true))
    ));

    let mut legacy = issue_plain();
    legacy.envelope.claims_commitment.value_encoding = CLAIM_COMMITMENT_VALUE_ENCODING.into();
    resign(&mut legacy, &signer);
    let (report, values) = validate(legacy, 1_750_000_000);
    assert!(report.valid);
    assert!(values.is_none());

    let mut swapped = issue_plain();
    swapped.envelope.claims_commitment.value_encoding =
        TYPED_CLAIM_COMMITMENT_VALUE_ENCODING.into();
    let (report, values) = validate(swapped, 1_750_000_000);
    assert!(!report.valid);
    assert!(values.is_none());

    let mut tampered = issue_plain();
    tampered.subject_bundle.claims.first_mut().unwrap().value = b"null".to_vec();
    let (report, values) = validate(tampered, 1_750_000_000);
    assert!(!report.valid);
    assert!(values.is_none());

    let without_verifier = issue_plain();
    let (report, values) = validate_credential_envelope_with_claims_command(
        without_verifier.envelope,
        Some(&without_verifier.subject_bundle),
        None,
        CredentialVerificationContext {
            now_unix: 1_750_000_000,
            audience: None,
            nonce: None,
        },
        CredentialValidationPolicy {
            require_signature: false,
            require_status: false,
            ..Default::default()
        },
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        report.decision,
        reallyme_credential::CredentialDecision::Indeterminate
    );
    assert!(values.is_none());

    let (report, values) = validate(issue_plain(), 1_800_000_000);
    assert!(!report.valid);
    assert!(values.is_none());
}

fn resign(issued: &mut IssueResult, signer: &DispatchCredentialIssuerSigner<'_>) {
    sign_credential_envelope(&mut issued.envelope, signer).unwrap();
    issued.subject_bundle.envelope_hash =
        credential_envelope_hash(&issued.envelope).unwrap().to_vec();
    issued.subject_bundle.issuer_signature = copy_signature(&issued.envelope.issuer_signature);
}

fn copy_signature(signature: &Signature) -> Signature {
    Signature {
        verification_key: signature.verification_key.clone(),
        raw_rs: signature.raw_rs.clone(),
    }
}
