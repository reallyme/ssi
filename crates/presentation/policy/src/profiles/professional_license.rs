// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::VpPolicy;

include!("generated/professional_license_operations_api.rs");

fn eu_professional_license_policy_impl() -> VpPolicy {
    VpPolicy {
        require_qeaa: true,
        min_qeaa_profile: Some("QEAA-ETSI-1.0".into()),
        min_identity_proofing_level: Some(3), // HIGH

        require_status: true,
        max_status_age_seconds: Some(86_400),

        // Only credentials of this claimset satisfy this profile.
        allowed_claimsets: Some(vec!["eu.professional_license.v1".into()]),

        ..VpPolicy::default()
    }
}
