// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::DIDDocument;

use identity_core_primitives::did_multikey::decode_did_multikey;
use reallyme_crypto::dispatch::validate_verification_method_multikey;

use identity_core_primitives::algorithm_map::alg_str_to_alg;
use identity_core_primitives::Algorithm;

use crate::keys::map_identity_to_crypto_alg;
use crate::validate::diagnostic::{DidValidationCode, DidValidationIssue, DidValidationLocation};

/// Result of verification-method semantic validation.
#[derive(Debug, Clone)]
pub struct VerificationMethodValidationResult {
    /// Whether all verification methods are semantically valid.
    pub ok: bool,

    /// Machine-readable validation issues collected for callers and tests.
    pub errors: Vec<DidValidationIssue>,
}

const MAX_DIAGNOSTIC_INDEX: u32 = u32::MAX;

fn vm_issue(index: usize) -> DidValidationIssue {
    let index = match u32::try_from(index) {
        Ok(value) => value,
        Err(_) => MAX_DIAGNOSTIC_INDEX,
    };
    DidValidationIssue::indexed(
        DidValidationCode::VerificationMethodInvalid,
        DidValidationLocation::VerificationMethod,
        index,
    )
}

/// Semantic validation of DID verification methods.
///
/// Mirrors TS validateVerificationMethods exactly.
pub fn validate_verification_methods(doc: &DIDDocument) -> VerificationMethodValidationResult {
    let mut errors = Vec::new();
    let methods = &doc.verification_method;
    let did = &doc.id;

    // ----------------------------------------------------
    // 1. IDs must be unique
    // ----------------------------------------------------
    {
        let mut seen = std::collections::HashSet::new();
        for (index, vm) in methods.iter().enumerate() {
            if !seen.insert(&vm.id) {
                errors.push(vm_issue(index));
            }
        }
    }

    // ----------------------------------------------------
    // 2. controller MUST equal DID
    // ----------------------------------------------------
    for (index, vm) in methods.iter().enumerate() {
        if vm.controller != *did {
            errors.push(vm_issue(index));
        }
    }

    // ----------------------------------------------------
    // 3–5. Multikey decode + semantic validation
    // ----------------------------------------------------
    for (index, vm) in methods.iter().enumerate() {
        // ---- algorithm string → semantic Algorithm ----
        let declared_alg = match vm.algorithm.as_deref() {
            Some(a) => a,
            None => {
                errors.push(vm_issue(index));
                continue;
            }
        };

        let sem_alg = match alg_str_to_alg(declared_alg) {
            Ok(a) => a,
            Err(_) => {
                errors.push(vm_issue(index));
                continue;
            }
        };

        let valid = if matches!(
            sem_alg,
            Algorithm::SlhDsaSha2_128s | Algorithm::SlhDsaSha2_256s
        ) {
            // FIPS 205 public keys consist of two fixed-length byte strings.
            vm.vm_type == "Multikey"
                && decode_did_multikey(sem_alg, &vm.public_key_multibase).is_ok()
        } else {
            map_identity_to_crypto_alg(sem_alg).is_ok_and(|crypto_alg| {
                validate_verification_method_multikey(
                    crypto_alg,
                    &vm.vm_type,
                    &vm.public_key_multibase,
                )
                .is_ok()
            })
        };
        if !valid {
            errors.push(vm_issue(index));
        }
    }

    VerificationMethodValidationResult {
        ok: errors.is_empty(),
        errors,
    }
}
