// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::attestation_client_auth::MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS;
use crate::error::{OauthError, OauthResult, Reason};

use super::WalletAttestationTrustEvidence;

include!("generated/freshness_methods_api.rs");

impl WalletAttestationTrustEvidence {
    fn validate_freshness_at_impl(
        &mut self,
        current_time: i64,
        max_age_seconds: i64,
    ) -> OauthResult<()> {
        self.valid_until_unix = effective_trust_deadline(
            self.evidence.evaluated_at.unix_timestamp(),
            self.valid_until_unix,
            current_time,
            max_age_seconds,
        )?;
        Ok(())
    }
}

fn effective_trust_deadline(
    evaluated_at: i64,
    receipt_deadline: i64,
    current_time: i64,
    max_age_seconds: i64,
) -> OauthResult<i64> {
    if current_time <= 0
        || max_age_seconds <= 0
        || max_age_seconds > MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS
    {
        return Err(OauthError::new(Reason::InvalidClientAttestation));
    }
    if evaluated_at > current_time {
        return Err(OauthError::new(
            Reason::AttestationTrustEvidenceFutureIssued,
        ));
    }
    let evidence_deadline = evaluated_at
        .checked_add(max_age_seconds)
        .ok_or(OauthError::new(Reason::InvalidAttestationReceipt))?;
    let effective_deadline = receipt_deadline.min(evidence_deadline);
    if effective_deadline < current_time {
        return Err(OauthError::new(Reason::AttestationTrustEvidenceStale));
    }
    Ok(effective_deadline)
}

#[cfg(kani)]
#[path = "freshness/proof_tests.rs"]
mod proof_tests;
