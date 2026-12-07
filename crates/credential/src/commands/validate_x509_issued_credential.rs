// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Outcome of evaluating an X.509 issuer's certification path against the
/// deployment's trust anchors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum X509IssuerTrust {
    /// The path chains to a configured trust anchor under the deployment policy.
    Trusted,
    /// The deployment policy rejected the path.
    Untrusted,
    /// Trust evidence was unavailable or did not support a decision.
    Indeterminate,
}

/// Validate a credential whose issuer is identified by an X.509 certificate.
///
/// The issuer key comes from the envelope's leaf certificate. `trust` is the
/// caller's evaluation of the envelope's certification path against its trust
/// anchors. The command records it in the certificate-chain and trust-chain
/// checks, which are mandatory for an X.509 issuer, and derives the decision
/// from every check together. An envelope whose key is not bound to its
/// X.509 issuer fails the certificate-chain check regardless of `trust`.
pub fn validate_x509_issued_credential_command(
    envelope: CredentialEnvelope,
    subject_bundle: Option<&SubjectPrivateBundle>,
    trust: X509IssuerTrust,
    verification_context: CredentialVerificationContext,
    policy: CredentialValidationPolicy,
    selected_checks: Vec<CredentialCheckName>,
) -> CredentialValidationResult {
    let bound = crate::bind_x509_issuer_key(&envelope);
    let verification_key = envelope.issuer_signature.verification_key.clone();
    let mut result = match &bound {
        Ok(key) => {
            let verifier = crate::DispatchCredentialIssuerVerifier {
                public_key: key.public_key.as_slice(),
                expected_verification_key: &verification_key,
            };
            validate_credential_envelope_command(
                envelope,
                subject_bundle,
                Some(&verifier as &dyn CredentialIssuerVerifier),
                verification_context,
                policy,
                selected_checks,
            )
        }
        Err(_) => validate_credential_envelope_command(
            envelope,
            subject_bundle,
            None,
            verification_context,
            policy,
            selected_checks,
        ),
    };

    let chain = match (&bound, trust) {
        (Err(error), _) => fail_with_code(
            CredentialCheckName::CertificateChain,
            code_from_error(error),
        ),
        (Ok(_), X509IssuerTrust::Trusted) => pass(CredentialCheckName::CertificateChain, true),
        (Ok(_), X509IssuerTrust::Untrusted) => fail_with_code(
            CredentialCheckName::CertificateChain,
            CredentialCheckCode::UntrustedIssuer,
        ),
        (Ok(_), X509IssuerTrust::Indeterminate) => {
            indeterminate(CredentialCheckName::CertificateChain, true)
        }
    };
    for name in [
        CredentialCheckName::CertificateChain,
        CredentialCheckName::TrustChain,
    ] {
        let outcome = CredentialCheckResult {
            name,
            ..chain.clone()
        };
        match result.checks.iter_mut().find(|check| check.name == name) {
            Some(check) => *check = outcome,
            None => result.checks.push(outcome),
        }
    }
    result.decision = decision_from_checks(&result.checks);
    result.valid = result.decision == CredentialDecision::Allow;
    result
}
