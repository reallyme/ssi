// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyCoreAttestation;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

/// Core attestation over a canonical DID core snapshot.
///
/// The attestation authenticates the core snapshot independently of its
/// transport envelope.
///
/// - One per signing verification method
/// - Signature is over canonical CBOR bytes
#[derive(Clone, PartialEq, Eq)]
pub struct CoreAttestation {
    /// Algorithm used to produce the signature
    pub algorithm: String,

    /// Verification method ID (e.g. "#ed25519")
    pub verification_method: String,

    /// Base64url-encoded signature bytes
    pub signature: String,
}

impl fmt::Debug for CoreAttestation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CoreAttestation([REDACTED])")
    }
}

impl Zeroize for CoreAttestation {
    fn zeroize(&mut self) {
        self.algorithm.zeroize();
        self.verification_method.zeroize();
        self.signature.zeroize();
    }
}

impl Serialize for CoreAttestation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyCoreAttestation::default()
            .with_algorithm(self.algorithm.clone())
            .with_verification_method(self.verification_method.clone())
            .with_signature(self.signature.clone())
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CoreAttestation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyCoreAttestation::deserialize(deserializer)?;
        Ok(Self {
            algorithm: wire.algorithm.as_ref().to_owned(),
            verification_method: wire.verification_method.as_ref().to_owned(),
            signature: wire.signature.as_ref().to_owned(),
        })
    }
}
