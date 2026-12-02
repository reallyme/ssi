// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{effective_trust_deadline, MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS};
use crate::error::{OauthError, Reason};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn receipt_freshness_enforces_both_deadlines() {
    let evaluated_at: i64 = kani::any();
    let receipt_deadline: i64 = kani::any();
    let now: i64 = kani::any();
    let max_age: i64 = kani::any();
    let result = effective_trust_deadline(evaluated_at, receipt_deadline, now, max_age)
        .map_err(|error: OauthError| error.reason());

    // Widen the clock calculations so the reference can compare elapsed age
    // independently of the production checked-add and deadline selection.
    let age = i128::from(now).saturating_sub(i128::from(evaluated_at));
    let local_deadline = i128::from(evaluated_at).saturating_add(i128::from(max_age));
    if now <= 0 || !(1..=MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS).contains(&max_age) {
        assert_eq!(result, Err(Reason::InvalidClientAttestation));
    } else if age < 0 {
        assert_eq!(result, Err(Reason::AttestationTrustEvidenceFutureIssued));
    } else if local_deadline > i128::from(i64::MAX) {
        assert_eq!(result, Err(Reason::InvalidAttestationReceipt));
    } else if age > i128::from(max_age) || now > receipt_deadline {
        assert_eq!(result, Err(Reason::AttestationTrustEvidenceStale));
    } else {
        assert!(result.is_ok());
        if let Ok(deadline) = result {
            assert!(deadline >= now && deadline <= receipt_deadline);
            assert!(i128::from(deadline) <= local_deadline);
            assert!(deadline == receipt_deadline || i128::from(deadline) == local_deadline);
        }
    }

    kani::cover!(result == Ok(now) && now == receipt_deadline && age < i128::from(max_age));
    kani::cover!(result == Ok(now) && now < receipt_deadline && age == i128::from(max_age));
    kani::cover!(result == Err(Reason::InvalidClientAttestation));
    kani::cover!(result == Err(Reason::AttestationTrustEvidenceFutureIssued));
    kani::cover!(result == Err(Reason::InvalidAttestationReceipt));
    kani::cover!(result == Err(Reason::AttestationTrustEvidenceStale) && now > receipt_deadline);
    kani::cover!(
        result == Err(Reason::AttestationTrustEvidenceStale)
            && now <= receipt_deadline
            && age > i128::from(max_age)
    );
}
