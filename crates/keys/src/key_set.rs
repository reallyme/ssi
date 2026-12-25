// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::fmt;

use zeroize::ZeroizeOnDrop;

use crate::{PrivateKeyMaterial, PublicKeyMultibase, VerificationMethodId};

include!("generated/key_set_models_api.rs");

impl Drop for KeySet {
    fn drop(&mut self) {
        // Drop the zeroizing identifiers and key material before releasing the maps.
        self.private_keys.clear();
        self.public_keys.clear();
    }
}

impl ZeroizeOnDrop for KeySet {}

include!("generated/key_set_methods_api.rs");

impl KeySet {
    fn new_impl() -> Self {
        Self::default()
    }
}

impl fmt::Debug for KeySet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeySet")
            .field("private_key_count", &self.private_keys.len())
            .field("public_key_count", &self.public_keys.len())
            .finish()
    }
}
