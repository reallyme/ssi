// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zeroizing ownership for converted did:me domain documents.

use core::fmt;

use reallyme_did_types::DIDDocument;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/sensitive_document_models_api.rs");

include!("generated/sensitive_document_methods_api.rs");

impl SensitiveDidDocument {
    pub(crate) fn from_document(inner: DIDDocument) -> Self {
        Self { inner }
    }

    fn as_document_impl(&self) -> &DIDDocument {
        &self.inner
    }

    fn into_document_impl(mut self) -> DIDDocument {
        core::mem::take(&mut self.inner)
    }
}

impl fmt::Debug for SensitiveDidDocument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SensitiveDidDocument(<redacted>)")
    }
}

impl Zeroize for SensitiveDidDocument {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SensitiveDidDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveDidDocument {}

#[cfg(test)]
#[path = "sensitive_document_tests.rs"]
mod tests;
