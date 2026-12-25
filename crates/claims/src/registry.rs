// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{claim_id_from_path, claim_path, ClaimDefinition, ClaimsRegistry};

include!("generated/registry_methods_api.rs");

impl ClaimsRegistry {
    fn claim_path_impl(claim_id: &str) -> Option<String> {
        claim_path(claim_id)
    }

    fn get_impl(&self, claim_id: &str) -> Option<&ClaimDefinition> {
        self.claims.get(claim_id)
    }

    fn get_by_path_impl(&self, path: &str) -> Option<&ClaimDefinition> {
        let claim_id = claim_id_from_path(path)?;
        self.claims.get(claim_id)
    }
}
