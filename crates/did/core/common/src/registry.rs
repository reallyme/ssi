// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::algorithm::Algorithm;

include!("generated/registry_models_api.rs");

include!("generated/registry_algorithms_api.rs");

include!("generated/registry_operations_api.rs");

fn lookup_by_algorithm_impl(alg: Algorithm) -> Option<&'static AlgorithmSpec> {
    ALGORITHM_REGISTRY.iter().find(|s| s.alg == alg)
}

fn lookup_by_multicodec_name_impl(name: &str) -> Option<&'static AlgorithmSpec> {
    ALGORITHM_REGISTRY
        .iter()
        .find(|s| s.multicodec_name == name)
}

fn lookup_by_profile_type_impl(profile: &str) -> Option<&'static AlgorithmSpec> {
    ALGORITHM_REGISTRY
        .iter()
        .find(|s| s.profile_type == Some(profile))
}
