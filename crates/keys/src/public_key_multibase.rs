// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use crate::KeySetError;
use identity_core_primitives::did_multikey::decode_slh_did_multikey;
use reallyme_codec::multikey::parse_multikey;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAX_PUBLIC_KEY_MULTIBASE_BYTES: usize = 32 * 1024;

include!("generated/public_key_multibase_models_api.rs");

impl fmt::Debug for PublicKeyMultibase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicKeyMultibase([REDACTED])")
    }
}

impl Zeroize for PublicKeyMultibase {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for PublicKeyMultibase {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PublicKeyMultibase {}

include!("generated/public_key_multibase_methods_api.rs");

impl PublicKeyMultibase {
    fn new_impl(value: impl Into<String>) -> Result<Self, KeySetError> {
        let value = value.into();

        if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MULTIBASE_BYTES {
            return Err(KeySetError::InvalidPublicKeyMultibase);
        }

        if parse_multikey(&value).is_err() && decode_slh_did_multikey(&value).is_err() {
            return Err(KeySetError::InvalidPublicKeyMultibase);
        }

        Ok(Self(value))
    }

    fn as_str_impl(&self) -> &str {
        &self.0
    }

    fn into_string_impl(mut self) -> String {
        core::mem::take(&mut self.0)
    }
}
