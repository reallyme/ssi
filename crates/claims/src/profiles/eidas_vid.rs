// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ClaimsRegistry;

use super::pid::eu_pid_v1;

include!("generated/eidas_vid_symbols_api.rs");

include!("generated/eidas_vid_operations_api.rs");

fn eu_eidas_vid_v1_impl() -> ClaimsRegistry {
    let mut registry = eu_pid_v1();
    registry.claimset_id = "eu.eidas-vid.v1".to_owned();
    registry
}
