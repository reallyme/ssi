// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use crate::KeySetError;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAX_VERIFICATION_METHOD_ID_BYTES: usize = 1024;

include!("generated/verification_method_id_models_api.rs");

impl fmt::Debug for VerificationMethodId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerificationMethodId([REDACTED])")
    }
}

impl Zeroize for VerificationMethodId {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for VerificationMethodId {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerificationMethodId {}

include!("generated/verification_method_id_methods_api.rs");

impl VerificationMethodId {
    fn new_impl(value: impl Into<String>) -> Result<Self, KeySetError> {
        let value = value.into();

        if value.is_empty()
            || value.len() > MAX_VERIFICATION_METHOD_ID_BYTES
            || value.chars().any(is_log_unsafe_char)
        {
            return Err(KeySetError::InvalidVerificationMethodId);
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

fn is_log_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}
