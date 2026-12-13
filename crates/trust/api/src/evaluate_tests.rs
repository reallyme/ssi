// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit tests for typed trust evaluation input and purpose policy.

use super::{
    core_context_for_authorization, policy_for_authorization, verify_credential_trust_api,
    CoreTrustPolicyId, CoreTrustPurpose,
};
use crate::{AuthorizationPurpose, TrustApiError};

use envelopes_x509::{CertificatePolicyId, ExtendedKeyUsagePurpose, QcType};
use reallyme_trust_core::{CertificateStatusPolicy, SignatureVerifier, StatusRequirement};

struct RejectingVerifier;

impl SignatureVerifier for RejectingVerifier {
    fn verify_chain(
        &self,
        _chain: &envelopes_x509::X509Chain,
        _now: time::OffsetDateTime,
    ) -> Result<(), reallyme_trust_core::SignatureVerifyError> {
        Err(reallyme_trust_core::SignatureVerifyError::InvalidSignature)
    }
}

#[test]
fn purpose_without_a_trusted_list_is_invalid_input() {
    let result = verify_credential_trust_api(
        Vec::new(),
        Vec::new(),
        &RejectingVerifier,
        None,
        None,
        Some(AuthorizationPurpose::QeaaIssuer),
        time::OffsetDateTime::UNIX_EPOCH,
    );
    assert!(matches!(result, Err(TrustApiError::InvalidInput)));
}

#[test]
fn qualified_purposes_require_leaf_and_intermediate_status() -> Result<(), TrustApiError> {
    let required = CertificateStatusPolicy {
        leaf: StatusRequirement::Required,
        intermediates: StatusRequirement::Required,
        trust_anchor: StatusRequirement::Exempt,
    };
    for purpose in [
        AuthorizationPurpose::QeaaIssuer,
        AuthorizationPurpose::QwacTlsServer,
        AuthorizationPurpose::QsealSigner,
        AuthorizationPurpose::QesSigner,
    ] {
        assert_eq!(
            core_context_for_authorization(purpose)?.status_policy,
            required
        );
    }
    assert_eq!(
        reallyme_trust_core::TrustEvaluationContext::default().status_policy,
        CertificateStatusPolicy::default()
    );
    Ok(())
}

#[test]
fn qualified_purposes_select_their_certificate_profiles() -> Result<(), TrustApiError> {
    let qwac = policy_for_authorization(Some(AuthorizationPurpose::QwacTlsServer))?;
    assert_eq!(
        qwac.required_leaf_eku_any_of,
        vec![ExtendedKeyUsagePurpose::ServerAuthentication]
    );
    assert!(qwac
        .required_policy_any_of
        .contains(&CertificatePolicyId::QevcpWeb));
    assert_eq!(
        qwac.required_qc_type_any_of,
        vec![QcType::WebAuthentication]
    );

    let qseal = policy_for_authorization(Some(AuthorizationPurpose::QsealSigner))?;
    assert!(qseal.required_leaf_eku_any_of.is_empty());
    assert!(qseal
        .required_policy_any_of
        .contains(&CertificatePolicyId::QcpLegalPerson));
    assert_eq!(qseal.required_qc_type_any_of, vec![QcType::ElectronicSeal]);
    Ok(())
}

#[test]
fn qualified_electronic_signature_policy_requires_natural_person_certificate_type(
) -> Result<(), TrustApiError> {
    let policy = policy_for_authorization(Some(AuthorizationPurpose::QesSigner))?;
    assert_eq!(
        policy.required_qc_type_any_of,
        vec![QcType::ElectronicSignature]
    );
    assert_eq!(
        policy.required_policy_any_of,
        vec![
            CertificatePolicyId::QcpNaturalPerson,
            CertificatePolicyId::QcpNaturalPersonQscd,
        ]
    );
    let context = core_context_for_authorization(AuthorizationPurpose::QesSigner)?;
    assert_eq!(context.purpose, CoreTrustPurpose::QesSigner);
    assert_eq!(context.policy_id, CoreTrustPolicyId::EuQesV1);
    Ok(())
}
