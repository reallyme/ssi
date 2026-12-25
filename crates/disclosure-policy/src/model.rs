// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::Algorithm;
use reallyme_vp_core::DisclosureMode;

include!("generated/model_models_api.rs");

impl Default for VpPolicy {
    fn default() -> Self {
        Self {
            allowed_issuer_algorithms: vec![
                Algorithm::Ed25519,
                Algorithm::P256,
                Algorithm::Secp256k1,
            ],
            allowed_holder_algorithms: vec![
                Algorithm::Ed25519,
                Algorithm::P256,
                Algorithm::Secp256k1,
            ],
            allow_sd_jwt: true,
            allow_zk: true,
            allow_mdoc: false,
            required_claims: Vec::new(),
            allowed_claimsets: None,
            require_status: true,
            max_status_age_seconds: None,
            require_qeaa: false,
            min_qeaa_profile: None,
            min_identity_proofing_level: None,
        }
    }
}

include!("generated/model_methods_api.rs");

impl VpPolicy {
    fn require_claim_impl(mut self, claim_path: impl Into<String>, mode: DisclosureMode) -> Self {
        self.required_claims.push(RequiredClaim {
            claim_path: claim_path.into(),
            mode,
            operand: PredicateOperand::None,
        });
        self
    }

    fn require_claim_with_operand_impl(
        mut self,
        claim_path: impl Into<String>,
        mode: DisclosureMode,
        operand: PredicateOperand,
    ) -> Self {
        self.required_claims.push(RequiredClaim {
            claim_path: claim_path.into(),
            mode,
            operand,
        });
        self
    }
}
