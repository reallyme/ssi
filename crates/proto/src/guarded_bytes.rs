// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::bytes::Buf;
use buffa::{DecodeError, FieldPayload, ProtoBytes, WirePayload};
use reallyme_crypto_proto::SecretBytes;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("generated/guarded_bytes_domain_api.rs");

include!("generated/guarded_bytes_methods_api.rs");

impl GuardedBytes {
    fn as_slice_impl(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn into_zeroizing_impl(mut self) -> Zeroizing<Vec<u8>> {
        core::mem::take(&mut self.0).into_zeroizing()
    }
}

impl From<Vec<u8>> for GuardedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}

impl AsRef<[u8]> for GuardedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::ops::Deref for GuardedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl Zeroize for GuardedBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for GuardedBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for GuardedBytes {}

impl ProtoBytes for GuardedBytes {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        SecretBytes::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        SecretBytes::decode_length_delimited(payload).map(Self)
    }
}

impl PartialEq<Vec<u8>> for GuardedBytes {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.0.eq(other)
    }
}
impl PartialEq<GuardedBytes> for Vec<u8> {
    fn eq(&self, other: &GuardedBytes) -> bool {
        other.0.eq(self)
    }
}
