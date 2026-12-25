// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use identity_core_primitives::Algorithm;
use reallyme_disclosure_policy::{
    EvaluationContext, ExtractedDisclosure, QeaaContext, StatusContext, VpPolicy,
};
use reallyme_vp_core::{
    ClaimDisclosure, DisclosureMode, MdocPresentation, Presentation, PresentationBinding,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{PresentationCommandReason, VpApiError};
use crate::{validate_vp, VpVerificationOutcome};

include!("generated/section_01_models_api.rs");

include!("generated/section_01_domain_api.rs");

include!("generated/section_01_result_api.rs");

impl core::fmt::Debug for PresentationExpected {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationExpected(<redacted>)")
    }
}

impl Zeroize for PresentationExpected {
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.nonce.zeroize();
        self.audience_hash.zeroize();
        self.response_uri.zeroize();
        self.transaction_data_hash.zeroize();
    }
}

impl Drop for PresentationExpected {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationExpected {}

include!("generated/section_01_methods_api.rs");

impl PresentationVerificationContext {
    fn try_new_impl(
        evaluation_time_unix: u64,
        presentation_time_unix: u64,
    ) -> Result<Self, VpApiError> {
        Self::try_new_with_optional_receipt(evaluation_time_unix, Some(presentation_time_unix))
    }

    fn try_new_with_optional_receipt_impl(
        evaluation_time_unix: u64,
        presentation_time_unix: Option<u64>,
    ) -> Result<Self, VpApiError> {
        let context = Self {
            evaluation_time_unix,
            presentation_time_unix,
        };
        if !context.is_valid() {
            return Err(VpApiError::InvalidCommand(
                PresentationCommandReason::InvalidBinding,
            ));
        }
        Ok(context)
    }

    pub(crate) fn is_valid(self) -> bool {
        self.evaluation_time_unix != 0
            && self.presentation_time_unix.is_none_or(|received_at| {
                received_at != 0 && received_at <= self.evaluation_time_unix
            })
    }
}

impl Zeroize for PresentationStatusFact {
    fn zeroize(&mut self) {
        self.checked = false;
        self.revoked = false;
        self.suspended = false;
        self.age_seconds.zeroize();
    }
}

impl core::fmt::Debug for PresentationQeaaFact {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationQeaaFact(<redacted>)")
    }
}

impl Zeroize for PresentationQeaaFact {
    fn zeroize(&mut self) {
        self.verified = false;
        self.profile.zeroize();
        self.identity_proofing_rank.zeroize();
    }
}

impl Drop for PresentationQeaaFact {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationQeaaFact {}

impl core::fmt::Debug for PresentationVerificationFacts {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationVerificationFacts(<redacted>)")
    }
}

impl Zeroize for PresentationVerificationFacts {
    fn zeroize(&mut self) {
        self.binding_ok = false;
        self.verified_nonce.zeroize();
        self.verified_audience_hash.zeroize();
        self.proof_verified = false;
        self.key_binding_ok.zeroize();
        self.issuer_trust_ok.zeroize();
        self.wallet_trust_ok.zeroize();
        self.transaction_data_ok.zeroize();
        self.age_over_attestation_ok.zeroize();
        self.state_ok.zeroize();
        self.response_uri_ok.zeroize();
        self.issuer_algorithm = Algorithm::Ed25519;
        self.holder_algorithm = Algorithm::Ed25519;
        self.claimset_id.zeroize();
        self.disclosures.zeroize();
        self.status.zeroize();
        self.qeaa.zeroize();
    }
}

impl Drop for PresentationVerificationFacts {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationVerificationFacts {}

include!("generated/section_01_api.rs");

impl core::fmt::Debug for PresentationRequestCreateRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationRequestCreateRequest(<redacted>)")
    }
}

impl Zeroize for PresentationRequestCreateRequest {
    fn zeroize(&mut self) {
        self.nonce.zeroize();
        self.state.zeroize();
        self.audience.zeroize();
        self.response_uri.zeroize();
        for disclosure in &mut self.required_claims {
            disclosure.claim_path.zeroize();
            disclosure.mode = DisclosureMode::Unspecified;
        }
        self.required_claims.clear();
        self.expires_at_unix.zeroize();
        self.purpose.zeroize();
    }
}

impl Drop for PresentationRequestCreateRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationRequestCreateRequest {}

impl core::fmt::Debug for PresentationRequestRecord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationRequestRecord(<redacted>)")
    }
}

impl Zeroize for PresentationRequestRecord {
    fn zeroize(&mut self) {
        self.request.zeroize();
        self.created_at_unix.zeroize();
    }
}

impl Drop for PresentationRequestRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationRequestRecord {}
