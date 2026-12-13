// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use std::collections::{HashMap, HashSet};

use crate::identifier::core_signature_input;
use crate::signing::attestation_crypto_algorithm;
use identity_core_primitives::did_multikey::decode_did_multikey;
use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_crypto::dispatch::verify;
use reallyme_did_types::{Attestation, UpdatePolicy, VerificationMethod};
use zeroize::Zeroizing;

use identity_core_primitives::algorithm_map::alg_str_to_alg;
use identity_core_primitives::Algorithm;

use crate::validate::diagnostic::{DidValidationCode, DidValidationIssue, DidValidationLocation};
use crate::validate::limits::{
    MAX_ATTESTATIONS, MAX_CORE_CBOR_ENCODED_BYTES, MAX_RELATIONSHIP_REFERENCES,
    MAX_VERIFICATION_METHODS,
};

/// Result of cryptographic attestation validation.
#[derive(Debug)]
pub struct AttestationValidationResult {
    /// Whether all attestations validated successfully.
    pub ok: bool,

    /// Machine-readable validation issues collected for callers and tests.
    pub errors: Vec<DidValidationIssue>,
}

/// Result of update-policy attestation authorization validation.
#[derive(Debug)]
pub struct AttestationPolicyValidationResult {
    /// Whether attestations satisfy the configured update policy.
    pub ok: bool,

    /// Machine-readable validation issues collected for callers and tests.
    pub errors: Vec<DidValidationIssue>,
}

const MAX_DIAGNOSTIC_INDEX: u32 = u32::MAX;

fn indexed_issue(code: DidValidationCode, index: usize) -> DidValidationIssue {
    let index = match u32::try_from(index) {
        Ok(value) => value,
        Err(_) => MAX_DIAGNOSTIC_INDEX,
    };
    DidValidationIssue::indexed(code, DidValidationLocation::Attestation, index)
}

fn attestation_issue(index: usize) -> DidValidationIssue {
    indexed_issue(DidValidationCode::AttestationInvalid, index)
}

fn policy_issue() -> DidValidationIssue {
    DidValidationIssue::new(
        DidValidationCode::AttestationPolicyNotSatisfied,
        DidValidationLocation::Attestation,
    )
}

/// Validate that core attestations satisfy updatePolicy.allowedVerificationMethods
/// and updatePolicy.threshold. Signature validity is checked separately by
/// `validate_attestations`; this policy check keeps control-plane authorization
/// explicit and auditable.
pub fn validate_attestation_policy(
    update_policy: &UpdatePolicy,
    verification_methods: &[VerificationMethod],
    attestations: &[Attestation],
) -> AttestationPolicyValidationResult {
    let mut errors = Vec::new();

    if attestations.len() > MAX_ATTESTATIONS
        || update_policy.allowed_verification_methods.len() > MAX_RELATIONSHIP_REFERENCES
    {
        return AttestationPolicyValidationResult {
            ok: false,
            errors: vec![DidValidationIssue::new(
                DidValidationCode::ResourceLimitExceeded,
                DidValidationLocation::Attestation,
            )],
        };
    }

    let threshold = update_policy.threshold.unwrap_or(1);
    let threshold_usize = match usize::try_from(threshold) {
        Ok(v) => v,
        Err(_) => {
            return AttestationPolicyValidationResult {
                ok: false,
                errors: vec![policy_issue()],
            };
        }
    };

    if threshold_usize == 0 || threshold_usize > update_policy.allowed_verification_methods.len() {
        errors.push(policy_issue());
    }

    let allowed: HashSet<&str> = update_policy
        .allowed_verification_methods
        .iter()
        .map(String::as_str)
        .collect();
    let mut satisfied: HashSet<&str> = HashSet::new();
    let mut satisfied_keys: HashSet<(Algorithm, Vec<u8>)> = HashSet::new();

    for (index, att) in attestations.iter().enumerate() {
        if allowed.contains(att.vm.as_str()) {
            // A signer may attest at most once; repeated entries never count twice.
            if !satisfied.insert(att.vm.as_str()) {
                errors.push(indexed_issue(
                    DidValidationCode::AttestationPolicyNotSatisfied,
                    index,
                ));
            }
            let Some(method) = verification_methods
                .iter()
                .find(|method| method.id == att.vm)
            else {
                errors.push(attestation_issue(index));
                continue;
            };
            // Thresholds count independent authorities, not aliases. Compare
            // the decoded multicodec identity and public-key bytes so alternate
            // textual encodings cannot make one key satisfy two policy slots.
            let Some(algorithm) = method
                .algorithm
                .as_deref()
                .and_then(|label| alg_str_to_alg(label).ok())
            else {
                errors.push(attestation_issue(index));
                continue;
            };
            let Ok(parsed) = decode_did_multikey(algorithm, &method.public_key_multibase) else {
                errors.push(attestation_issue(index));
                continue;
            };
            let parsed_key = (algorithm, parsed.public_key().to_vec());
            if !satisfied_keys.insert(parsed_key) {
                errors.push(indexed_issue(
                    DidValidationCode::AttestationPolicyNotSatisfied,
                    index,
                ));
            }
        } else {
            errors.push(indexed_issue(
                DidValidationCode::AttestationPolicyNotSatisfied,
                index,
            ));
        }
    }

    if threshold_usize > 0 && satisfied_keys.len() < threshold_usize {
        errors.push(policy_issue());
    }

    AttestationPolicyValidationResult {
        ok: errors.is_empty(),
        errors,
    }
}

/// Validate ALL attestations inside a DID Document.
///
/// `verification_methods` must be the controller keys committed in a signed
/// canonical core (the document's own genesis core, or the previous core for an
/// update), never the unsigned JSON `verificationMethod` projection. The
/// full-document validators decode them from core bytes before calling this.
pub fn validate_attestations(
    verification_methods: &[VerificationMethod],
    attestations: &[Attestation],
    core_cbor_b64url: &str,
) -> AttestationValidationResult {
    let mut errors = Vec::new();

    if attestations.len() > MAX_ATTESTATIONS
        || verification_methods.len() > MAX_VERIFICATION_METHODS
        || core_cbor_b64url.len() > MAX_CORE_CBOR_ENCODED_BYTES
    {
        return AttestationValidationResult {
            ok: false,
            errors: vec![DidValidationIssue::new(
                DidValidationCode::ResourceLimitExceeded,
                DidValidationLocation::Attestation,
            )],
        };
    }

    let core_bytes = match base64url_to_bytes(core_cbor_b64url) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => {
            return AttestationValidationResult {
                ok: false,
                errors: vec![DidValidationIssue::new(
                    DidValidationCode::CoreCborEncodingInvalid,
                    DidValidationLocation::Core,
                )],
            };
        }
    };
    let signing_input = match core_signature_input(&core_bytes) {
        Ok(input) => Zeroizing::new(input),
        Err(_) => {
            return AttestationValidationResult {
                ok: false,
                errors: vec![DidValidationIssue::new(
                    DidValidationCode::ResourceLimitExceeded,
                    DidValidationLocation::Core,
                )],
            };
        }
    };

    let vm_by_id: HashMap<&str, &VerificationMethod> = verification_methods
        .iter()
        .map(|vm| (vm.id.as_str(), vm))
        .collect();

    for (index, attestation) in attestations.iter().enumerate() {
        let Some(method) = vm_by_id.get(attestation.vm.as_str()) else {
            errors.push(attestation_issue(index));
            continue;
        };
        if let Err(code) = validate_attestation_signature(method, attestation, &signing_input) {
            errors.push(indexed_issue(code, index));
        }
    }

    AttestationValidationResult {
        ok: errors.is_empty(),
        errors,
    }
}

pub(crate) fn validate_attestation_signature(
    method: &VerificationMethod,
    attestation: &Attestation,
    signing_input: &[u8],
) -> Result<(), DidValidationCode> {
    let invalid_attestation = DidValidationCode::AttestationInvalid;
    let invalid_signature = DidValidationCode::AttestationSignatureInvalid;
    let method_label = method.algorithm.as_deref().ok_or(invalid_attestation)?;
    let algorithm = alg_str_to_alg(method_label).map_err(|_| invalid_attestation)?;
    let attested_algorithm = alg_str_to_alg(&attestation.alg).map_err(|_| invalid_attestation)?;
    if algorithm != attested_algorithm {
        return Err(invalid_attestation);
    }

    if !signature_length_is_valid(algorithm, attestation.sig.len()) {
        return Err(invalid_signature);
    }
    let signature = base64url_to_bytes(&attestation.sig)
        .map(Zeroizing::new)
        .map_err(|_| invalid_attestation)?;
    let multikey = decode_did_multikey(algorithm, &method.public_key_multibase)
        .map_err(|_| invalid_attestation)?;
    let crypto_algorithm = attestation_crypto_algorithm(algorithm).ok_or(invalid_attestation)?;
    verify(
        crypto_algorithm,
        multikey.public_key(),
        signing_input,
        &signature,
    )
    .map_err(|_| invalid_signature)
}

fn signature_length_is_valid(algorithm: Algorithm, encoded_bytes: usize) -> bool {
    // These are the unpadded base64url lengths of the exact FIPS 205
    // signatures. Reject oversize values before allocating or calling Crypto.
    const SLH_128S_SIGNATURE_B64URL_BYTES: usize = 10_475;
    const SLH_256S_SIGNATURE_B64URL_BYTES: usize = 39_723;
    match algorithm {
        Algorithm::SlhDsaSha2_128s => encoded_bytes == SLH_128S_SIGNATURE_B64URL_BYTES,
        Algorithm::SlhDsaSha2_256s => encoded_bytes == SLH_256S_SIGNATURE_B64URL_BYTES,
        _ => encoded_bytes <= SLH_256S_SIGNATURE_B64URL_BYTES,
    }
}
