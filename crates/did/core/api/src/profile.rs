// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use reallyme_did_core::CreateOptions;

include!("generated/profile_models_api.rs");

include!("generated/profile_methods_api.rs");

impl DidProfile {
    fn as_str_impl(&self) -> &'static str {
        match self {
            DidProfile::CoreIdentity => "core-identity",
            DidProfile::PublicProfile => "public-profile",
            DidProfile::PublicProfileIssuer => "public-profile-issuer",
            DidProfile::Issuer => "issuer",
            DidProfile::Messaging => "messaging",
            DidProfile::Payment => "payment",
        }
    }
}

include!("generated/profile_operations_api.rs");

fn build_profile_impl(profile: DidProfile, did: &str) -> CreateOptions {
    use reallyme_did_core::profile::{build_profile as core_build, DidProfile as CoreProfile};

    let core_profile = match profile {
        DidProfile::CoreIdentity => CoreProfile::CoreIdentity,
        DidProfile::PublicProfile => CoreProfile::PublicProfile,
        DidProfile::PublicProfileIssuer => CoreProfile::PublicProfileIssuer,
        DidProfile::Issuer => CoreProfile::Issuer,
        DidProfile::Messaging => CoreProfile::Messaging,
        DidProfile::Payment => CoreProfile::Payment,
    };

    core_build(core_profile, did)
}
