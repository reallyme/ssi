// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/describe_algorithms_models_api.rs");

include!("generated/describe_algorithms_methods_api.rs");

impl PublicKeyProfile {
    const fn algorithm_impl(&self) -> PublicKeyAlgorithm {
        match self {
            Self::Rsa { .. } => PublicKeyAlgorithm::Rsa,
            Self::Ec { .. } => PublicKeyAlgorithm::Ec,
            Self::Ed25519 => PublicKeyAlgorithm::Ed25519,
            Self::Ed448 => PublicKeyAlgorithm::Ed448,
            Self::Dsa { .. } => PublicKeyAlgorithm::Dsa,
            Self::Other { .. } => PublicKeyAlgorithm::Other,
        }
    }
}

impl Default for PublicKeyProfile {
    fn default() -> Self {
        Self::Other {
            algorithm: ObjectIdentifier("0.0".to_owned()),
            bits: 0,
        }
    }
}

include!("generated/describe_algorithms_result_api.rs");

impl Default for SignatureAlgorithm {
    fn default() -> Self {
        Self::Other(ObjectIdentifier("0.0".to_owned()))
    }
}
