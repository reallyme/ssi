// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::Zeroize;

include!("generated/digest_models_api.rs");

include!("generated/digest_methods_api.rs");

impl ArtifactDigest {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self(*reallyme_crypto::sha2::digest(bytes).as_bytes())
    }

    fn sha256_impl(bytes: &[u8]) -> Self {
        Self::of(bytes)
    }

    const fn from_bytes_impl(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    const fn as_bytes_impl(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for ArtifactDigest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ArtifactDigest(<redacted>)")
    }
}

impl From<&ArtifactDigest> for reallyme_ssi_proto::generated::legacy_registration::ArtifactDigest {
    fn from(digest: &ArtifactDigest) -> Self {
        Self::default().with_value(digest.0.to_vec())
    }
}
