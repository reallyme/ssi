// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use identity_core_primitives::Algorithm;
use std::sync::Arc;
use zeroize::Zeroize;

/// The signed representation determines whether a projection commitment is required.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum CoreFormat {
    ProjectionBound,
    PublicV1,
}

include!("generated/core_models_api.rs");

include!("generated/core_methods_api.rs");

impl UpdatePolicy {
    fn effective_threshold_impl(&self) -> u64 {
        self.threshold.unwrap_or(1)
    }
}
