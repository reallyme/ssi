// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

//
// ------------------------------------------------------------
// DID Document (JSON-facing, MUST be camelCase)
// ------------------------------------------------------------
//

// Clone is deliberate for immutable DID transition validation. Every clone is
// an owned identifying copy and therefore receives the same drop cleanup.
include!("generated/section_01_models_api.rs");

//
// ------------------------------------------------------------
// Controller (string | string[])
// ------------------------------------------------------------
//

impl Default for Controller {
    fn default() -> Self {
        Controller::Single(String::new())
    }
}

//
// ------------------------------------------------------------
// Verification Method
// ------------------------------------------------------------
//

//
// ------------------------------------------------------------
// Service
// ------------------------------------------------------------
//

//
// ------------------------------------------------------------
// Update Policy
// ------------------------------------------------------------
//

include!("generated/section_01_methods_api.rs");

impl UpdatePolicy {
    fn effective_threshold_impl(&self) -> u64 {
        self.threshold.unwrap_or(1)
    }
}

//
// ------------------------------------------------------------
// Attestation
// ------------------------------------------------------------
//

//
// ------------------------------------------------------------
// Data Integrity Proof
// ------------------------------------------------------------
//

//
// ------------------------------------------------------------
// Domain Verification
// ------------------------------------------------------------
//

impl Zeroize for DIDDocument {
    fn zeroize(&mut self) {
        zeroize_strings(&mut self.context);
        self.id.zeroize();
        match &mut self.controller {
            Controller::Single(controller) => controller.zeroize(),
            Controller::Multiple(controllers) => zeroize_strings(controllers),
        }
        zeroize_strings(&mut self.also_known_as);
        self.sequence = 0;
        self.prev.zeroize();
        self.nonce.zeroize();
        self.hardware_bound = None;
        self.biometric_protected = None;
        self.user_verification_method.zeroize();
        self.device_model.zeroize();
        self.core_cbor.zeroize();
        self.current_core.zeroize();
        zeroize_strings(&mut self.key_history);

        for method in &mut self.verification_method {
            method.zeroize();
        }
        self.verification_method.clear();
        zeroize_strings(&mut self.authentication);
        zeroize_strings(&mut self.assertion_method);
        zeroize_strings(&mut self.capability_invocation);
        zeroize_strings(&mut self.key_agreement);

        for service in &mut self.service {
            service.zeroize();
        }
        self.service.clear();

        if let Some(policy) = &mut self.update_policy {
            policy.zeroize();
        }
        self.update_policy = None;

        for attestation in &mut self.attestations {
            attestation.zeroize();
        }
        self.attestations.clear();

        if let Some(proof) = &mut self.data_integrity_proof {
            proof.zeroize();
        }
        self.data_integrity_proof = None;

        for verification in &mut self.domain_verification {
            verification.zeroize();
        }
        self.domain_verification.clear();
        self.eudi_level_of_assurance.zeroize();
        self.eudi_schema_version.zeroize();
    }
}

impl Zeroize for Controller {
    fn zeroize(&mut self) {
        match self {
            Self::Single(controller) => controller.zeroize(),
            Self::Multiple(controllers) => zeroize_strings(controllers),
        }
    }
}

impl Zeroize for VerificationMethod {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.vm_type.zeroize();
        self.controller.zeroize();
        self.public_key_multibase.zeroize();
        self.algorithm.zeroize();
    }
}

impl Zeroize for Service {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.service_type.zeroize();
        self.service_endpoint.zeroize();
    }
}

impl Zeroize for UpdatePolicy {
    fn zeroize(&mut self) {
        zeroize_strings(&mut self.allowed_verification_methods);
        self.threshold = None;
    }
}

impl Zeroize for Attestation {
    fn zeroize(&mut self) {
        self.alg.zeroize();
        self.vm.zeroize();
        self.sig.zeroize();
    }
}

impl Zeroize for DataIntegrityProof {
    fn zeroize(&mut self) {
        self.proof_type.zeroize();
        self.cryptosuite.zeroize();
        self.proof_purpose.zeroize();
        self.verification_method.zeroize();
        self.created.zeroize();
        self.jws.zeroize();
    }
}
