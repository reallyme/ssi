// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::KeySet;

include!("generated/copy_keys_methods_api.rs");

impl KeySet {
    fn copy_into_impl(&self, target: &mut KeySet) {
        target.private_keys.clear();
        target.public_keys.clear();

        target.private_keys = self
            .private_keys
            .iter()
            .map(|(id, private_key)| (id.clone(), private_key.duplicate()))
            .collect();
        target.public_keys = self.public_keys.clone();
    }
}
