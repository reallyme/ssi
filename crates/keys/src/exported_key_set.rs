// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::fmt;

use crate::KeySetError;
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonMember, LegacyJsonObject, LegacyJsonValue,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod admit;
mod serialize;

// Keep the emitted document within the same ceiling as Codec admission.
const MAX_DOCUMENT_BYTES: usize = 16 * 1_048_576;

const MAX_EXPORTED_KEY_ENTRIES: usize = 4_096;
pub(super) const MAX_EXPORTED_PRIVATE_KEY_BYTES: usize = 21_848;
const MAX_EXPORTED_PUBLIC_KEY_BYTES: usize = 32 * 1_024;
const MAX_VERIFICATION_METHOD_ID_BYTES: usize = 1_024;

include!("generated/exported_key_set_models_api.rs");

include!("generated/exported_key_set_methods_api.rs");

impl ExportedPrivateKey {
    fn new_impl(encoded: String) -> Self {
        Self {
            encoded: Zeroizing::new(encoded),
        }
    }

    fn as_str_impl(&self) -> &str {
        self.encoded.as_str()
    }
}

impl fmt::Debug for ExportedPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl ExportedKeySet {
    fn from_json_impl(input: &str) -> Result<Self, KeySetError> {
        admit::decode_key_set(input)
    }

    fn to_json_impl(&self) -> Result<Zeroizing<String>, KeySetError> {
        let document = serialize::project(self)?;
        identity_core_primitives::encode_json::encode_guarded_json_text(
            &document,
            MAX_DOCUMENT_BYTES,
        )
        .map_err(|_| KeySetError::SerializationFailed)
    }
}

impl fmt::Debug for ExportedKeySet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExportedKeySet")
            .field("private_key_count", &self.private.len())
            .field("public_key_count", &self.public.len())
            .finish()
    }
}

impl Zeroize for ExportedKeySet {
    fn zeroize(&mut self) {
        for (mut id, private_key) in core::mem::take(&mut self.private) {
            id.zeroize();
            drop(private_key);
        }
        for (mut id, mut public_key) in core::mem::take(&mut self.public) {
            id.zeroize();
            public_key.zeroize();
        }
    }
}

impl Drop for ExportedKeySet {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ExportedKeySet {}
