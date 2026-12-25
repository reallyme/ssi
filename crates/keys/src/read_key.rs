// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{KeySet, KeySetError, PrivateKeyMaterial, VerificationMethodId};
use zeroize::Zeroizing;

include!("generated/read_key_methods_api.rs");

impl KeySet {
    fn private_key_impl(&self, id: &str) -> Result<&PrivateKeyMaterial, KeySetError> {
        let id = VerificationMethodId::new(id)?;

        self.private_keys
            .get(&id)
            .ok_or(KeySetError::MissingPrivateKey)
    }

    fn get_private_impl(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, KeySetError> {
        Ok(self.private_key(id)?.to_vec())
    }

    fn public_key_impl(&self, id: &str) -> Result<&str, KeySetError> {
        let id = VerificationMethodId::new(id)?;

        self.public_keys
            .get(&id)
            .map(crate::PublicKeyMultibase::as_str)
            .ok_or(KeySetError::MissingPublicKey)
    }

    fn get_public_impl(&self, id: &str) -> Result<String, KeySetError> {
        Ok(self.public_key(id)?.to_owned())
    }
}
