// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::KeySetError;

const MAX_PRIVATE_KEY_BYTES: usize = 16 * 1024;

include!("generated/private_key_material_models_api.rs");

include!("generated/private_key_material_methods_api.rs");

impl PrivateKeyMaterial {
    fn new_impl(bytes: Vec<u8>) -> Result<Self, KeySetError> {
        Self::new_zeroizing(Zeroizing::new(bytes))
    }

    fn new_zeroizing_impl(bytes: Zeroizing<Vec<u8>>) -> Result<Self, KeySetError> {
        if bytes.is_empty() || bytes.len() > MAX_PRIVATE_KEY_BYTES {
            return Err(KeySetError::InvalidPrivateKeyMaterial);
        }

        Ok(Self {
            bytes: SecretBox::new(Box::new(bytes)),
        })
    }

    fn expose_secret_impl(&self) -> &[u8] {
        self.bytes.expose_secret().as_slice()
    }

    fn to_vec_impl(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.bytes.expose_secret().to_vec())
    }
}

impl PrivateKeyMaterial {
    /// Produce an independent zeroizing copy.
    ///
    /// Deliberately not exposed as `Clone`: duplicating secret material is
    /// confined to explicit, crate-internal snapshot operations.
    pub(crate) fn duplicate(&self) -> Self {
        Self {
            bytes: SecretBox::new(Box::new(Zeroizing::new(
                self.bytes.expose_secret().to_vec(),
            ))),
        }
    }
}

impl fmt::Debug for PrivateKeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateKeyMaterial")
            .field("len", &self.bytes.expose_secret().len())
            .field("bytes", &"<redacted>")
            .finish()
    }
}
