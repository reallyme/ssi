// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use identity_core_primitives::validate_json::JsonBoundaryError;
use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyCoreAttestation;
use zeroize::Zeroize;

include!("generated/attestation_models_api.rs");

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

impl Drop for CoreAttestation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for CoreAttestation {}

impl From<CoreAttestation> for reallyme_did_types::Attestation {
    fn from(mut value: CoreAttestation) -> Self {
        // Transfer each allocation directly between wiping owners.
        Self {
            alg: core::mem::take(&mut value.algorithm),
            vm: core::mem::take(&mut value.verification_method),
            sig: core::mem::take(&mut value.signature),
        }
    }
}

impl From<&CoreAttestation> for LegacyCoreAttestation {
    fn from(value: &CoreAttestation) -> Self {
        Self::default()
            .with_algorithm(value.algorithm.clone())
            .with_verification_method(value.verification_method.clone())
            .with_signature(value.signature.clone())
    }
}

impl From<&LegacyCoreAttestation> for CoreAttestation {
    fn from(wire: &LegacyCoreAttestation) -> Self {
        Self {
            algorithm: wire.algorithm.as_ref().to_owned(),
            verification_method: wire.verification_method.as_ref().to_owned(),
            signature: wire.signature.as_ref().to_owned(),
        }
    }
}

impl TryFrom<&str> for CoreAttestation {
    type Error = JsonBoundaryError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyCoreAttestation = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| JsonBoundaryError::invalid_document())?;
        Ok(Self::from(&wire))
    }
}
