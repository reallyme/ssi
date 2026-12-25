// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::core::HashAlgorithm;

use crate::SdJwtEnvelopeError;

const SD_JWT_SHA_256: &str = "sha-256";

include!("generated/hash_algorithm_models_api.rs");

include!("generated/hash_algorithm_methods_api.rs");

impl SdJwtHashAlgorithm {
    const fn default_for_sd_jwt_impl() -> Self {
        SdJwtHashAlgorithm::Sha256
    }

    const fn name_impl(self) -> &'static str {
        match self {
            SdJwtHashAlgorithm::Sha256 => SD_JWT_SHA_256,
        }
    }

    pub(crate) const fn dispatch_algorithm(self) -> HashAlgorithm {
        match self {
            SdJwtHashAlgorithm::Sha256 => HashAlgorithm::Sha2_256,
        }
    }

    fn parse_impl(value: &str) -> Result<Self, SdJwtEnvelopeError> {
        match value {
            SD_JWT_SHA_256 => Ok(SdJwtHashAlgorithm::Sha256),
            _ => Err(SdJwtEnvelopeError::UnsupportedHashAlgorithm),
        }
    }
}
