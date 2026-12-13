// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential::{
    CredentialCheckCode, CredentialCheckName, CredentialCheckOutcome, CredentialDecision,
    CredentialKind, CredentialValidationPolicy, CredentialVerificationContext,
};

use super::{TestVerifier, sample_envelope, test_signer};

#[test]
fn signature_only_report_preserves_required_absence_and_expiration() {
    let policy = CredentialValidationPolicy {
        require_status: false,
        require_trust_chain: true,
        ..CredentialValidationPolicy::default()
    };
    let verifier = TestVerifier {
        expected_method: "did:web:issuer.example#key-1",
    };
    for (expired, expected) in [
        (false, CredentialDecision::Indeterminate),
        (true, CredentialDecision::Deny),
    ] {
        let mut envelope = sample_envelope(CredentialKind::Pid);
        assert_eq!(
            reallyme_credential::sign_credential_envelope(&mut envelope, &test_signer()),
            Ok(())
        );
        let now_unix = if expired {
            envelope.valid_until
        } else {
            envelope.valid_from
        };
        let result = reallyme_credential::validate_credential_envelope_command(
            envelope,
            None,
            Some(&verifier),
            CredentialVerificationContext {
                now_unix,
                audience: None,
                nonce: None,
            },
            policy,
            vec![CredentialCheckName::Signature],
        );
        assert!(!result.valid);
        assert_eq!(result.decision, expected);
        assert!(result.checks.iter().any(|check| {
            check.name == CredentialCheckName::Signature
                && check.outcome == CredentialCheckOutcome::Pass
        }));
        assert!(result.checks.iter().any(|check| {
            check.name == CredentialCheckName::TrustChain
                && check.mandatory
                && check.outcome == CredentialCheckOutcome::Indeterminate
                && check.code == CredentialCheckCode::EvidenceRequired
        }));
        if expected == CredentialDecision::Deny {
            assert!(result.checks.iter().any(|check| {
                check.name == CredentialCheckName::Expiration
                    && check.mandatory
                    && check.outcome == CredentialCheckOutcome::Fail
                    && check.code == CredentialCheckCode::Expired
            }));
        }
        assert!(result.checks.iter().all(|check| check.mandatory));
    }
}
