// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::update::error::UpdateError;
use reallyme_did_types::VerificationMethod;
use std::collections::HashMap;

include!("generated/rotation_providers_api.rs");

fn apply_rotations_impl(
    old_vms: &[VerificationMethod],
    rotate: &HashMap<String, bool>,
    key_lookup: impl Fn(&str) -> Option<String>,
) -> Result<Vec<VerificationMethod>, UpdateError> {
    // 1. Validate rotation map refers only to existing VMs
    for (vm_id, do_rotate) in rotate {
        if *do_rotate && !old_vms.iter().any(|vm| vm.id == *vm_id) {
            return Err(UpdateError::UnknownVerificationMethod);
        }
    }

    // 2. Apply rotations
    let mut out = Vec::new();
    out.try_reserve_exact(old_vms.len())
        .map_err(|_| UpdateError::InvalidState)?;

    for vm in old_vms {
        let mut vm2 = vm.clone();

        if rotate.get(&vm.id) == Some(&true) {
            let new_pub = key_lookup(&vm.id).ok_or(UpdateError::MissingRotatedKey)?;

            vm2.public_key_multibase = new_pub;
        }

        out.push(vm2);
    }

    Ok(out)
}
