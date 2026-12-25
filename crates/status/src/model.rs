// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/model_models_api.rs");

include!("generated/model_domain_api.rs");

impl core::fmt::Debug for StatusListSignature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StatusListSignature")
            .field("alg", &self.alg)
            .field("sig_bytes", &redacted_len(self.sig_bytes.len()))
            .finish()
    }
}

impl core::fmt::Debug for StatusList {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StatusList")
            .field("issuer", &redacted_len(self.issuer.len()))
            .field("purpose", &self.purpose)
            .field("issued_at", &self.issued_at)
            .field("next_update", &self.next_update)
            .field("encoded_list", &redacted_len(self.encoded_list.len()))
            .field("length", &self.length)
            .field(
                "list_id",
                &self.list_id.as_ref().map(|value| redacted_len(value.len())),
            )
            .field("signature", &self.signature)
            .finish()
    }
}

impl Zeroize for StatusList {
    fn zeroize(&mut self) {
        self.issuer.zeroize();
        self.purpose.zeroize();
        self.issued_at.zeroize();
        self.next_update.zeroize();
        self.encoded_list.zeroize();
        self.length.zeroize();
        if let Some(list_id) = &mut self.list_id {
            list_id.zeroize();
        }
        self.signature.zeroize();
    }
}

impl Drop for StatusList {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for StatusList {}

fn redacted_len(len: usize) -> RedactedLen {
    RedactedLen { len }
}

struct RedactedLen {
    len: usize,
}

impl core::fmt::Debug for RedactedLen {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("redacted")
            .field("len", &self.len)
            .finish()
    }
}
