// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_vp_core::MdocPresentation;

use super::{
    expected_binding, facts, presentation, valid_zk_presentation, verify_presentation,
    verify_request_with, Presentation, PresentationCheckCode, PresentationCheckName,
    PresentationCheckOutcome, PresentationCommandReason, PresentationDecision,
    PresentationStatusFact, PresentationVerificationContext, VpApiError,
};

const EVALUATION_TIME: u64 = 1_700_000_000;
const ZK_EXPIRY: u64 = EVALUATION_TIME + 1;

#[test]
fn strict_and_optional_verification_time_constructors_enforce_ordering() -> Result<(), VpApiError> {
    let strict = PresentationVerificationContext::try_new(EVALUATION_TIME, EVALUATION_TIME)?;
    assert_eq!(strict.presentation_time_unix, Some(EVALUATION_TIME));
    let absent =
        PresentationVerificationContext::try_new_with_optional_receipt(EVALUATION_TIME, None)?;
    assert_eq!(absent.evaluation_time_unix, EVALUATION_TIME);
    assert_eq!(absent.presentation_time_unix, None);

    let invalid_binding = Err(VpApiError::InvalidCommand(
        PresentationCommandReason::InvalidBinding,
    ));
    assert_eq!(
        PresentationVerificationContext::try_new(EVALUATION_TIME, 0),
        invalid_binding,
    );
    for (evaluation_time, receipt_time) in [
        (0, None),
        (EVALUATION_TIME, Some(0)),
        (EVALUATION_TIME, Some(ZK_EXPIRY)),
    ] {
        assert_eq!(
            PresentationVerificationContext::try_new_with_optional_receipt(
                evaluation_time,
                receipt_time,
            ),
            invalid_binding,
        );
    }
    Ok(())
}

#[test]
fn authenticated_policy_facts_can_be_evaluated_without_receipt_time() -> Result<(), VpApiError> {
    let context =
        PresentationVerificationContext::try_new_with_optional_receipt(EVALUATION_TIME, None)?;
    let mdoc = Presentation::Mdoc(Box::new(MdocPresentation {
        device_response: vec![1],
        envelope_hash: Some([3; 32]),
        doc_type: Some("eu.europa.ec.eudi.pid.1".to_owned()),
    }));
    for artifact in [presentation(), valid_zk_presentation(), mdoc] {
        let mut request = verify_request_with(expected_binding(), facts(), Vec::new());
        request.presentation = artifact;
        request.verification_context = context;
        request.policy.allow_mdoc = true;

        let result = verify_presentation(request);
        assert_eq!(result.decision(), PresentationDecision::Allow);
        assert!(result.is_valid());
    }
    Ok(())
}

#[test]
fn absent_receipt_time_does_not_waive_authenticated_binding() -> Result<(), VpApiError> {
    let mut unbound_facts = facts();
    unbound_facts.verified_nonce = None;
    let mut request = verify_request_with(expected_binding(), unbound_facts, Vec::new());
    request.verification_context =
        PresentationVerificationContext::try_new_with_optional_receipt(EVALUATION_TIME, None)?;

    let result = verify_presentation(request);
    assert_eq!(result.decision(), PresentationDecision::Deny);
    assert!(result.presentation_checks().iter().any(|check| {
        check.name == PresentationCheckName::Nonce
            && check.outcome == PresentationCheckOutcome::Fail
            && check.code == PresentationCheckCode::BindingMismatch
            && check.mandatory
    }));
    Ok(())
}

#[test]
fn zk_expiry_is_checked_at_evaluation_time_with_or_without_receipt() -> Result<(), VpApiError> {
    for receipt_time in [None, Some(EVALUATION_TIME)] {
        let mut request = verify_request_with(expected_binding(), facts(), Vec::new());
        request.presentation = valid_zk_presentation();
        request.verification_context =
            PresentationVerificationContext::try_new_with_optional_receipt(
                ZK_EXPIRY,
                receipt_time,
            )?;

        let result = verify_presentation(request);
        assert_eq!(result.decision(), PresentationDecision::Deny);
        assert!(result.presentation_checks().iter().any(|check| {
            check.name == PresentationCheckName::HolderBinding
                && check.outcome == PresentationCheckOutcome::Fail
                && check.code == PresentationCheckCode::BindingMismatch
                && check.mandatory
        }));
    }
    Ok(())
}

#[test]
fn status_freshness_requires_its_own_evidence_without_receipt_time() -> Result<(), VpApiError> {
    let mut status_facts = facts();
    status_facts.status = Some(PresentationStatusFact {
        checked: true,
        revoked: false,
        suspended: false,
        age_seconds: None,
    });
    let mut request = verify_request_with(expected_binding(), status_facts, Vec::new());
    request.verification_context =
        PresentationVerificationContext::try_new_with_optional_receipt(EVALUATION_TIME, None)?;
    request.policy.max_status_age_seconds = Some(120);

    let result = verify_presentation(request);
    assert_eq!(result.decision(), PresentationDecision::Deny);
    assert!(result.presentation_checks().iter().any(|check| {
        check.name == PresentationCheckName::VerifierPolicy
            && check.outcome == PresentationCheckOutcome::Fail
            && check.code == PresentationCheckCode::PolicyRejected
            && check.mandatory
    }));
    Ok(())
}
