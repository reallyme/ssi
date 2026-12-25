// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::bytes::Buf;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::GuardedBytes;

include!("generated/commitment_json_value_domain_api.rs");

impl From<Vec<u8>> for CommitmentJsonValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}

impl AsRef<[u8]> for CommitmentJsonValue {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl core::ops::Deref for CommitmentJsonValue {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

impl Zeroize for CommitmentJsonValue {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for CommitmentJsonValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CommitmentJsonValue {}

include!("generated/commitment_json_value_limits_api.rs");
