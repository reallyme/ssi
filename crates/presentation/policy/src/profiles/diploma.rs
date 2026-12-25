// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::VpPolicy;

include!("generated/diploma_operations_api.rs");

fn eu_diploma_policy_impl() -> VpPolicy {
    VpPolicy {
        require_qeaa: false,

        require_status: true,
        max_status_age_seconds: Some(30 * 86_400), // 30 days

        // Only credentials of this claimset satisfy this profile.
        allowed_claimsets: Some(vec!["eu.diploma.v1".into()]),

        ..VpPolicy::default()
    }
}
