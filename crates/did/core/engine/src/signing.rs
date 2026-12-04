// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use core::mem;

use crate::attestation::CoreAttestation;
use crate::canonical::encode_core;
use crate::core::CoreFormat;
use crate::core::{CoreVerificationMethod, DidCore};
use crate::error::DidCoreError;
use crate::identifier::core_signature_input;

use identity_core_primitives::algorithm_map::alg_to_did_alg_str;
use identity_core_primitives::Algorithm as IdentityAlgorithm;
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::core::Algorithm as CryptoAlgorithm;
use reallyme_crypto::dispatch::sign;
use std::collections::HashSet;
use zeroize::Zeroizing;

/// Map an identity-level algorithm to the crypto algorithm used for core attestations.
///
/// Returns `None` for algorithms that are not core attestation algorithms. The
/// set must stay identical to the attestation verifier in
/// `validate::attestation`: P-256 is used for ES256 Data Integrity proofs and
/// relationship keys, but it is not a did:me update-authority algorithm.
pub(crate) fn attestation_crypto_algorithm(alg: IdentityAlgorithm) -> Option<CryptoAlgorithm> {
    match alg {
        IdentityAlgorithm::Ed25519 => Some(CryptoAlgorithm::Ed25519),
        IdentityAlgorithm::Secp256k1 => Some(CryptoAlgorithm::Secp256k1),
        IdentityAlgorithm::MlDsa87 => Some(CryptoAlgorithm::MlDsa87),
        IdentityAlgorithm::SlhDsaSha2_128s => Some(CryptoAlgorithm::SlhDsaSha2_128s),
        IdentityAlgorithm::SlhDsaSha2_256s => Some(CryptoAlgorithm::SlhDsaSha2_256s),

        // Not core attestation algorithms
        IdentityAlgorithm::P256 => None,
        IdentityAlgorithm::X25519 => None,
        IdentityAlgorithm::MlKem768 => None,
        IdentityAlgorithm::MlKem1024 => None,
        _ => None,
    }
}

/// Return true when `alg` may authorize did:me core updates (sign attestations).
#[must_use]
pub fn is_attestation_algorithm(alg: IdentityAlgorithm) -> bool {
    attestation_crypto_algorithm(alg).is_some()
}

/// Produce core attestations over the canonical DID core.
///
/// - Enforces updatePolicy.allowed
/// - Enforces signing algorithm eligibility
/// - Uses the `reallyme-crypto` dispatch facade
pub fn sign_core(
    core: &DidCore,
    controller_keys: &[CoreVerificationMethod],
    allowed: &[String],
    key_lookup: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<Vec<CoreAttestation>, DidCoreError> {
    sign_core_with_policy(
        core,
        controller_keys,
        allowed,
        core.update_policy.threshold,
        key_lookup,
    )
}

/// Produce attestations over `core`, authorized by an explicit update policy.
///
/// Genesis signing uses the core's own policy. Updates are different: the new
/// core bytes are signed, but the previous active policy authorizes the
/// transition. Keeping the policy explicit prevents accidental validation
/// against the newly proposed policy during policy rotation.
pub fn sign_core_with_policy(
    core: &DidCore,
    controller_keys: &[CoreVerificationMethod],
    allowed: &[String],
    threshold: Option<u64>,
    key_lookup: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<Vec<CoreAttestation>, DidCoreError> {
    let bytes = Zeroizing::new(encode_core(core, CoreFormat::ProjectionBound)?);
    sign_encoded_core(&bytes, controller_keys, allowed, threshold, key_lookup)
}

pub(crate) fn sign_encoded_core(
    bytes: &[u8],
    controller_keys: &[CoreVerificationMethod],
    allowed: &[String],
    threshold: Option<u64>,
    key_lookup: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<Vec<CoreAttestation>, DidCoreError> {
    let threshold = threshold.unwrap_or(1);
    let threshold_usize = usize::try_from(threshold).map_err(|_| DidCoreError::PolicyViolation)?;

    if threshold_usize == 0 || threshold_usize > allowed.len() {
        return Err(DidCoreError::PolicyViolation);
    }

    // Every allowed reference must name a controller key with an attestation
    // algorithm; otherwise the policy could never be verified.
    let mut allowed_key_material = HashSet::new();
    let mut selected_keys = Vec::new();
    selected_keys
        .try_reserve_exact(allowed.len())
        .map_err(|_| DidCoreError::InternalInvariant)?;
    for id in allowed {
        let mut matching_keys = controller_keys.iter().filter(|vm| &vm.id == id);
        let vm = matching_keys.next().ok_or(DidCoreError::PolicyViolation)?;
        if matching_keys.next().is_some()
            || attestation_crypto_algorithm(vm.algorithm).is_none()
            || !allowed_key_material.insert(vm.public_key_multibase.as_str())
        {
            return Err(DidCoreError::PolicyViolation);
        }
        selected_keys.push(vm);
    }
    selected_keys.sort_by(|left, right| left.id.cmp(&right.id));

    let signing_input = Zeroizing::new(core_signature_input(bytes)?);
    // Keep partially produced attestations protected if signing fails or the
    // available keys fall short of the authorized threshold.
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(selected_keys.len())
        .map_err(|_| DidCoreError::InternalInvariant)?;

    for vm in selected_keys {
        // 1. Identity algorithm is already typed and was admitted above.
        let identity_alg = vm.algorithm;

        // 2. Map to crypto algorithm (rejected above for allowed keys)
        let crypto_alg = match attestation_crypto_algorithm(identity_alg) {
            Some(a) => a,
            None => return Err(DidCoreError::PolicyViolation),
        };

        // 3. Lookup private key; the engine-owned copy is cleared on drop.
        let Some(secret) = key_lookup(&vm.id).map(Zeroizing::new) else {
            continue;
        };

        // 4. Sign canonical core
        let sig = sign(crypto_alg, &secret, &signing_input)
            .map(Zeroizing::new)
            .map_err(|error| {
                DidCoreError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                        error.reason(),
                        DidCoreError::InternalInvariant.into(),
                    ),
                )
            })?;

        // 5. Emit attestation in canonical verification-method order.
        out.push(CoreAttestation {
            algorithm: alg_to_did_alg_str(identity_alg).to_string(),
            verification_method: vm.id.clone(),
            signature: bytes_to_base64url(&sig),
        });
    }

    // The generated attestations must satisfy the authorizing policy threshold.
    if out.len() < threshold_usize {
        return Err(DidCoreError::PolicyViolation);
    }

    Ok(mem::take(&mut *out))
}
