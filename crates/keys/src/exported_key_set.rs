// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::fmt;

use crate::generated::identity::keys::v1::KeySetExport;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod admit;
mod serialize;

use admit::decode_key_set;

const MAX_EXPORTED_KEY_ENTRIES: usize = 4_096;
pub(super) const MAX_EXPORTED_PRIVATE_KEY_BYTES: usize = 21_848;
const MAX_EXPORTED_PUBLIC_KEY_BYTES: usize = 32 * 1_024;
const MAX_VERIFICATION_METHOD_ID_BYTES: usize = 1_024;

/// Base64-encoded private key material for JSON import/export.
///
/// This wrapper preserves the external JSON shape as a string while keeping the
/// in-memory export value redacted in debug output and zeroized on drop.
pub struct ExportedPrivateKey {
    encoded: Zeroizing<String>,
}

impl ExportedPrivateKey {
    /// Wrap an encoded private key string.
    ///
    /// The caller is responsible for passing an already validated encoding;
    /// import validation happens when an `ExportedKeySet` is consumed.
    #[must_use]
    pub fn new(encoded: String) -> Self {
        Self {
            encoded: Zeroizing::new(encoded),
        }
    }

    /// Borrow the encoded private key string for serialization or import.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.encoded.as_str()
    }
}

impl fmt::Debug for ExportedPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for ExportedPrivateKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PrivateKeyVisitor;

        impl Visitor<'_> for PrivateKeyVisitor {
            type Value = ExportedPrivateKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("bounded base64 private key material")
            }

            fn visit_borrowed_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAX_EXPORTED_PRIVATE_KEY_BYTES {
                    return Err(E::custom("private key encoding exceeds limit"));
                }
                Ok(ExportedPrivateKey::new(value.to_owned()))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_borrowed_str(value)
            }

            fn visit_string<E>(self, mut value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAX_EXPORTED_PRIVATE_KEY_BYTES {
                    value.zeroize();
                    return Err(E::custom("private key encoding exceeds limit"));
                }
                Ok(ExportedPrivateKey::new(value))
            }
        }

        deserializer.deserialize_string(PrivateKeyVisitor)
    }
}

/// JSON-compatible key-set representation.
///
/// Private values are base64-encoded secret key material. `Debug` is redacted so
/// accidental assertion or tracing output cannot leak the encoded private keys.
pub struct ExportedKeySet {
    /// Base64-encoded private key material keyed by verification method id.
    pub private: BTreeMap<String, ExportedPrivateKey>,

    /// Multibase/multikey public key material keyed by verification method id.
    pub public: BTreeMap<String, String>,
}

impl ExportedKeySet {
    /// Serialize this key set into owned zeroizing JSON storage.
    ///
    /// Generic `Serialize` is intentionally not implemented: a caller-chosen
    /// serializer could grow ordinary heap buffers containing base64 private
    /// keys without any cleanup guarantee.
    pub fn to_json(&self) -> Result<Zeroizing<String>, crate::KeySetError> {
        serialize::to_json(self)
    }
}

impl<'de> Deserialize<'de> for ExportedKeySet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let proto = decode_key_set(deserializer)?;
        let mut output = Self {
            private: BTreeMap::new(),
            public: BTreeMap::new(),
        };
        for (id, value) in &proto.private {
            output.private.insert(
                id.as_ref().to_owned(),
                ExportedPrivateKey::new(value.as_ref().to_owned()),
            );
        }
        for (id, value) in &proto.public {
            output
                .public
                .insert(id.as_ref().to_owned(), value.as_ref().to_owned());
        }
        Ok(output)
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
