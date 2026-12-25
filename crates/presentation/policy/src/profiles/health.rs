// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// health.rs
use crate::VpPolicy;
use identity_core_primitives::Algorithm;

include!("generated/health_operations_api.rs");

fn eu_health_policy_impl() -> VpPolicy {
    VpPolicy {
        require_status: true,
        max_status_age_seconds: Some(24 * 3600), // daily

        require_qeaa: false, // depends on member state
        min_qeaa_profile: None,
        min_identity_proofing_level: None,

        allowed_issuer_algorithms: vec![Algorithm::P256],
        allowed_holder_algorithms: vec![Algorithm::P256],

        allow_sd_jwt: true,
        allow_zk: false, // health ZK not standardized yet

        // Only credentials of this claimset satisfy this profile.
        allowed_claimsets: Some(vec!["eu.health.v1".into()]),

        ..VpPolicy::default()
    }
}
