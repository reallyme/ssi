// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use std::collections::HashSet;

use identity_core_primitives::algorithm_map::alg_str_to_alg;
use identity_core_primitives::algorithm_map::alg_to_did_alg_str;
use identity_core_primitives::Algorithm;

use reallyme_crypto::core::RngOutputKind;
use reallyme_crypto::csprng::{generate_bytes, OsSecureRandom};
use reallyme_did_types::{DIDDocument, VerificationMethod};

use crate::error::DidApiError;
use crate::profile::{build_profile, DidProfile};
use reallyme_keys::KeySet;

use reallyme_did_core::signing::is_attestation_algorithm;
use reallyme_did_core::update::policy::validate_update_policy;
use reallyme_did_core::{
    create_engine, derive_genesis_identifier,
    keys::{generate_keypair_for_algorithm, public_key_to_multikey_for_algorithm},
    CreateOptions, DidCoreError,
};
use reallyme_did_method_me::GENESIS_NONCE_LEN;

include!("generated/create_result_api.rs");

fn populate_genesis_nonce(opts: &mut CreateOptions) -> Result<(), DidApiError> {
    if opts.sequence == 1 && opts.nonce.is_none() {
        let mut rng = OsSecureRandom;
        let nonce = generate_bytes::<GENESIS_NONCE_LEN>(&mut rng, RngOutputKind::Generic)
            .map_err(|_| DidApiError::EngineFailure)?;
        opts.nonce = Some(nonce.as_bytes().to_vec());
    }
    Ok(())
}

fn derive_and_apply_genesis_identifier(opts: &mut CreateOptions) -> Result<(), DidApiError> {
    if opts.sequence != 1 {
        return Ok(());
    }

    if opts.nonce.is_none() {
        return Err(DidApiError::MissingGenesisNonce);
    }
    let self_controlled = opts.controller.is_empty()
        || matches!(opts.controller.as_slice(), [controller] if controller == &opts.id);
    let did = derive_genesis_identifier(opts).map_err(|_| DidApiError::EngineFailure)?;

    opts.id = did.clone();
    if self_controlled {
        opts.controller = vec![did.clone()];
    }
    for vm in &mut opts.controller_keys {
        vm.controller = did.clone();
    }

    Ok(())
}

fn apply_profile_update_policy(
    opts: &mut CreateOptions,
    policy: UpdatePolicyInput,
) -> Result<(), DidApiError> {
    if let Some(allowed) = policy.allowed_keys {
        opts.allowed_verification_methods = allowed;
    }
    opts.threshold = policy.threshold.or(opts.threshold);

    let allowed = &opts.allowed_verification_methods;
    validate_update_policy(allowed, opts.threshold).map_err(|_| DidApiError::PolicyViolation)?;
    if allowed.len() > opts.controller_keys.len() {
        return Err(DidApiError::PolicyViolation);
    }
    // Check preset membership before generating keys. Each entry must name a
    // distinct method that can authorize a core update.
    let mut seen = HashSet::with_capacity(allowed.len());
    if !allowed.iter().all(|id| {
        seen.insert(id)
            && opts
                .controller_keys
                .iter()
                .find(|method| &method.id == id)
                .and_then(|method| method.algorithm.as_deref())
                .and_then(|algorithm| alg_str_to_alg(algorithm).ok())
                .is_some_and(is_attestation_algorithm)
    }) {
        return Err(DidApiError::PolicyViolation);
    }

    // did:me projects capabilityInvocation from the committed update policy.
    opts.invocation.clone_from(allowed);
    Ok(())
}

include!("generated/create_operations_api.rs");

fn build_create_options_impl(
    cfg: CreateConfig,
    did: &str,
    ks: &mut KeySet,
) -> Result<CreateOptions, DidApiError> {
    let manual_configuration = cfg.profile.is_none()
        && (cfg.verification_methods.is_some()
            || cfg.authentication.is_some()
            || cfg.assertion.is_some()
            || cfg.invocation.is_some()
            || cfg.key_agreement.is_some()
            || cfg.update_policy.is_some());
    let selected_profile = if manual_configuration {
        None
    } else {
        Some(cfg.profile.unwrap_or(DidProfile::CoreIdentity))
    };

    // ------------------------------------------------------------
    // 1. Base CreateOptions
    // ------------------------------------------------------------
    let mut opts = if let Some(profile) = selected_profile {
        let mut opts = build_profile(profile, did);
        if let Some(policy) = cfg.update_policy {
            apply_profile_update_policy(&mut opts, policy)?;
        }
        opts
    } else {
        CreateOptions {
            id: did.into(),
            controller: vec![did.into()],
            sequence: 1,
            prev: None,

            controller_keys: vec![],
            authentication: vec![],
            assertion: vec![],
            invocation: vec![],
            key_agreement: vec![],

            services: cfg.services.unwrap_or_default(),
            allowed_verification_methods: cfg
                .update_policy
                .as_ref()
                .and_then(|p| p.allowed_keys.clone())
                .unwrap_or_default(),
            threshold: cfg.update_policy.as_ref().and_then(|p| p.threshold),
            nonce: None,
            // Applied after profile/manual selection so callers receive the same
            // explicit domain-binding semantics in both creation modes.
            domain_verification: Vec::new(),

            also_known_as: cfg.also_known_as.unwrap_or_default(),
            hardware_bound: cfg.hardware_bound,
            biometric_protected: cfg.biometric_protected,
            user_verification_method: cfg.user_verification_method,
            device_model: cfg.device_model,

            created: None, // set below
        }
    };

    opts.domain_verification = cfg.domain_verification.unwrap_or_default();

    // APPLY host-supplied timestamp for BOTH profile + manual
    opts.created = cfg.created;

    // ------------------------------------------------------------
    // 1a. Manual-mode relationship propagation
    // ------------------------------------------------------------
    if manual_configuration {
        if let Some(v) = cfg.authentication {
            opts.authentication = v;
        }
        if let Some(v) = cfg.assertion {
            opts.assertion = v;
        }
        if let Some(v) = cfg.invocation {
            opts.invocation = v;
        }
        if let Some(v) = cfg.key_agreement {
            opts.key_agreement = v;
        }
    }

    // ------------------------------------------------------------
    // 2. PROFILE MODE — generate keys for all VMs
    // ------------------------------------------------------------
    if !opts.controller_keys.is_empty() {
        for vm in &mut opts.controller_keys {
            let alg_str = vm
                .algorithm
                .as_deref()
                .ok_or(DidApiError::MissingVerificationMethodAlgorithm)?;

            let alg = alg_str_to_alg(alg_str).map_err(|_| DidApiError::UnsupportedAlgorithm)?;

            vm.algorithm = Some(alg_to_did_alg_str(alg).to_string());

            let (public, secret) = generate_keypair_for_algorithm(alg).map_err(|source| {
                DidApiError::from_component(source, DidApiError::EngineFailure)
            })?;

            let multikey =
                public_key_to_multikey_for_algorithm(alg, &public).map_err(|source| {
                    DidApiError::from_component(source, DidApiError::EngineFailure)
                })?;

            ks.put_key_zeroizing(&vm.id, secret, multikey.clone())
                .map_err(|source| {
                    DidApiError::from_component(source, DidApiError::EngineFailure)
                })?;
            vm.public_key_multibase = multikey;
        }

        populate_genesis_nonce(&mut opts)?;
        derive_and_apply_genesis_identifier(&mut opts)?;
        return Ok(opts);
    }

    // ------------------------------------------------------------
    // 3. MANUAL MODE (no profile)
    // ------------------------------------------------------------
    let vms = cfg
        .verification_methods
        .ok_or(DidApiError::MissingVerificationMethods)?;

    for (id, alg) in vms {
        let (public, secret) = generate_keypair_for_algorithm(alg)
            .map_err(|source| DidApiError::from_component(source, DidApiError::EngineFailure))?;

        let multikey = public_key_to_multikey_for_algorithm(alg, &public)
            .map_err(|source| DidApiError::from_component(source, DidApiError::EngineFailure))?;

        ks.put_key_zeroizing(&id, secret, multikey.clone())
            .map_err(|source| DidApiError::from_component(source, DidApiError::EngineFailure))?;

        opts.controller_keys.push(VerificationMethod {
            id,
            vm_type: "Multikey".into(),
            controller: did.into(),
            algorithm: Some(alg_to_did_alg_str(alg).to_string()),
            public_key_multibase: multikey,
        });
    }

    // Manual mode: if caller didn’t provide update_policy.allowed, default to
    // every verification method that can sign core attestations. Key-agreement
    // and P-256 keys can never satisfy an update policy.
    if opts.allowed_verification_methods.is_empty() {
        opts.allowed_verification_methods = opts
            .controller_keys
            .iter()
            .filter(|vm| {
                vm.algorithm
                    .as_deref()
                    .and_then(|alg| alg_str_to_alg(alg).ok())
                    .is_some_and(is_attestation_algorithm)
            })
            .map(|vm| vm.id.clone())
            .collect();
    }

    populate_genesis_nonce(&mut opts)?;
    derive_and_apply_genesis_identifier(&mut opts)?;

    Ok(opts)
}

fn create_did_impl(cfg: CreateConfig, did: &str) -> Result<(DIDDocument, KeySet), DidApiError> {
    if !did.starts_with("did:me:") {
        return Err(DidApiError::UnsupportedDidMethod);
    }

    let mut ks = KeySet::new();

    let opts = build_create_options(cfg, did, &mut ks)?;

    // Find the private keys in the keyset
    let res = create_engine(&opts, |id| {
        let key_id = id
            .rsplit('#')
            .next()
            .map(|f| format!("#{}", f))
            .unwrap_or_else(|| id.to_string());
        ks.get_private(&key_id)
            .ok()
            .and_then(|key| (!key.is_empty()).then_some(key.to_vec()))
    })
    .map_err(|err| {
        let context = match &err {
            DidCoreError::PolicyViolation => DidApiError::PolicyViolation,
            DidCoreError::Upstream(_)
            | DidCoreError::InvalidCanonicalState(_)
            | DidCoreError::HashingFailed
            | DidCoreError::InvalidCid
            | DidCoreError::InternalInvariant
            | DidCoreError::MissingPrivateKey => DidApiError::EngineFailure,
            // The engine owns this externally extensible enum. Origin still
            // flows through its exhaustive StackErrorSource implementation.
            _ => DidApiError::EngineFailure,
        };
        DidApiError::from_component(err, context)
    })?;

    Ok((res.document, ks))
}
