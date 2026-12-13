// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use reallyme_codec::base64::bytes_to_base64;
use reallyme_crypto::operations::constant_time::equal;
use zeroize::Zeroizing;

use crate::exported_key_set::MAX_EXPORTED_PRIVATE_KEY_BYTES;
use crate::generated::identity::keys::v1::KeySetExport;
use crate::import_key_set::decode_private_key;
use crate::{KeySet, KeySetError, PublicKeyMultibase, VerificationMethodId};

// Bounds the two map entries, including the longest admitted method, public
// Multikey and Base64 private material. This is separate from legacy JSON limits.
const MAX_SINGLE_KEY_PROTOBUF_BYTES: usize = 64 * 1024;
const MAX_SINGLE_KEY_PROTOBUF_DEPTH: u32 = 4;
const MAX_SINGLE_KEY_DECODE_ELEMENT_MEMORY: usize = 128 * 1024;

impl KeySet {
    /// Encode one key pair using the generated portable single-key contract.
    ///
    /// The result contains plaintext private material. Keep it in the custody
    /// boundary and wrap it before storage or transfer.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the selected key pair is unavailable or cannot
    /// be serialized within the portable profile's bounds.
    pub fn export_single_key_protobuf(
        &self,
        method: &VerificationMethodId,
    ) -> Result<Zeroizing<Vec<u8>>, KeySetError> {
        let private = self
            .private_keys
            .get(method)
            .ok_or(KeySetError::MissingPrivateKey)?;
        let public = self
            .public_keys
            .get(method)
            .ok_or(KeySetError::MissingPublicKey)?;
        let mut export = KeySetExport::default();
        export.private.insert(
            method.as_str().into(),
            bytes_to_base64(private.expose_secret()).into(),
        );
        export
            .public
            .insert(method.as_str().into(), public.as_str().into());

        let length = export
            .try_encoded_len()
            .ok()
            .and_then(|length| usize::try_from(length).ok())
            .filter(|length| *length <= MAX_SINGLE_KEY_PROTOBUF_BYTES)
            .ok_or(KeySetError::SerializationFailed)?;
        let mut encoded = Zeroizing::new(Vec::new());
        encoded
            .try_reserve_exact(length)
            .map_err(|_| KeySetError::SerializationFailed)?;
        export
            .try_encode(&mut *encoded)
            .map_err(|_| KeySetError::SerializationFailed)?;
        Ok(encoded)
    }

    /// Import one unwrapped key pair selected by trusted method state.
    ///
    /// Both the method identifier and public Multikey must come from the
    /// authoritative key binding. Keep the supplied bytes in a wiping owner.
    ///
    /// # Errors
    ///
    /// Rejects malformed or noncanonical binary data and any private material
    /// that does not derive the expected public key.
    pub fn import_single_key_protobuf(
        encoded: &[u8],
        method: &VerificationMethodId,
        public: &PublicKeyMultibase,
    ) -> Result<Self, KeySetError> {
        let invalid = KeySetError::InvalidPortableKeySetEncoding;
        let export: KeySetExport = DecodeOptions::new()
            .with_max_message_size(MAX_SINGLE_KEY_PROTOBUF_BYTES)
            .with_recursion_limit(MAX_SINGLE_KEY_PROTOBUF_DEPTH)
            .with_element_memory_limit(MAX_SINGLE_KEY_DECODE_ELEMENT_MEMORY)
            .decode_from_slice(encoded)
            .map_err(|_| invalid)?;
        if export.private.len() != 1 || export.public.len() != 1 {
            return Err(invalid);
        }
        let (private_method, private) = export.private.iter().next().ok_or(invalid)?;
        let (public_method, exported_public) = export.public.iter().next().ok_or(invalid)?;
        if private_method.as_ref() != method.as_str() || public_method.as_ref() != method.as_str() {
            return Err(KeySetError::InvalidVerificationMethodId);
        }
        if private.as_ref().len() > MAX_EXPORTED_PRIVATE_KEY_BYTES {
            return Err(invalid);
        }
        if exported_public.as_ref() != public.as_str() {
            return Err(KeySetError::KeyPairMismatch);
        }

        let mut keys = Self::new();
        keys.put_key_zeroizing(
            method.as_str(),
            decode_private_key(private.as_ref())?,
            public.as_str(),
        )?;
        // The one-pair encoding also rejects duplicate map entries, unknown
        // fields, arbitrary field ordering and alternate private encodings.
        let canonical = keys.export_single_key_protobuf(method)?;
        if !equal(encoded, &canonical) {
            return Err(invalid);
        }
        Ok(keys)
    }
}

#[cfg(test)]
#[path = "single_key_protobuf_tests.rs"]
mod tests;
