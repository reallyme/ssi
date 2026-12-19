// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Create a canonical DID core, its attestations, and its document projection.
///
/// - validate inputs
/// - autopopulate domain verification bindings
/// - build DidCore
/// - canonical CBOR
/// - CID
/// - core attestations
/// - DIDDocument projection
///
/// `key_lookup` provides the private key bytes for a given verification method id (e.g. "#ed25519").
pub fn create_engine(
    opts: &CreateOptions,
    key_lookup: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<CreateResult, DidCoreError> {
    create_for_format(opts, key_lookup, CoreFormat::ProjectionBound)
}

/// Create an authenticated genesis document in the public did:me v1 default profile.
///
/// The caller may separately attach an optional CID proof with the chosen
/// assertion key and the public did:me proof signing API.
pub fn create_public_did_document(
    opts: &CreateOptions,
    key_lookup: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<CreateResult, DidCoreError> {
    if opts.sequence != 1 {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::InvalidCreatePreconditions,
        ));
    }
    let result = create_for_format(opts, key_lookup, CoreFormat::PublicV1)?;
    let verification_env = DomainVerificationEnv {
        resolve_txt: None,
        fetch_url: None,
    };
    if !validate_public_did_document(&result.document, verification_env).ok {
        return Err(DidCoreError::PolicyViolation);
    }
    Ok(result)
}

fn canonical_controller_keys(
    opts: &CreateOptions,
) -> Result<Vec<CoreVerificationMethod>, DidCoreError> {
    let mut keys = opts
        .controller_keys
        .iter()
        .map(|vm| {
            let alg_str = vm
                .algorithm
                .as_deref()
                .ok_or(DidCoreError::InvalidCanonicalState(
                    CanonicalStateViolation::MissingVerificationMethodAlgorithm,
                ))?;

            let alg = match alg_str {
                // Proof encoding → semantic key algorithm
                "ES256" => Algorithm::P256,

                // Common P-256 aliases (input convenience).
                "P-256" | "P256" | "p256" => Algorithm::P256,

                // Semantic algorithms (must match identity_core_primitives::Algorithm::from_str)
                other => Algorithm::from_str(other).map_err(|_| {
                    DidCoreError::InvalidCanonicalState(
                        CanonicalStateViolation::UnsupportedVerificationMethodAlgorithm,
                    )
                })?,
            };

            Ok(CoreVerificationMethod {
                id: vm.id.clone(),
                vm_type: "Multikey".into(),
                algorithm: alg,
                public_key_multibase: vm.public_key_multibase.clone(),
            })
        })
        .collect::<Result<Vec<_>, DidCoreError>>()?;
    keys.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(keys)
}

/// Derive the public DID from the complete sequence-one authoring options.
/// A self-controlled request may use its provisional identifier as controller.
pub fn derive_genesis_identifier(opts: &CreateOptions) -> Result<String, DidCoreError> {
    if opts.sequence != 1 || opts.prev.is_some() {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::InvalidCreatePreconditions,
        ));
    }
    let mut controllers = opts.controller.clone();
    if controllers.is_empty() {
        controllers.push(opts.id.clone());
    }
    controllers.sort();
    let core = zeroize::Zeroizing::new(DidCore {
        id: opts.id.clone(),
        sequence: 1,
        controller: controllers,
        controller_keys: canonical_controller_keys(opts)?,
        authentication: opts.authentication.clone(),
        assertion: opts.assertion.clone(),
        key_agreement: opts.key_agreement.clone(),
        services: map_services(&opts.services)?,
        projection_hash: [0; 32],
        nonce: opts.nonce.clone(),
        update_policy: CoreUpdatePolicy {
            allowed_verification_methods: opts.allowed_verification_methods.clone(),
            threshold: opts.threshold,
        },
        prev: None,
    });
    checked_genesis_identifier(&core)
}

fn checked_genesis_identifier(core: &DidCore) -> Result<String, DidCoreError> {
    crate::identifier::genesis_identifier_for_core(core).map_err(|_| {
        DidCoreError::InvalidCanonicalState(CanonicalStateViolation::GenesisIdentifierMismatch)
    })
}

fn create_for_format(
    opts: &CreateOptions,
    key_lookup: impl Fn(&str) -> Option<Vec<u8>>,
    format: CoreFormat,
) -> Result<CreateResult, DidCoreError> {
    // 0. Basic preconditions
    if opts.id.is_empty()
        || opts.controller.is_empty()
        || opts.controller.first().is_none_or(String::is_empty)
        || opts.sequence < 1
        || (opts.sequence == 1
            && (opts.prev.is_some() || opts.nonce.as_ref().map(|n| n.len()) != Some(16)))
        || (opts.sequence > 1 && (opts.prev.is_none() || opts.nonce.is_some()))
    {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::InvalidCreatePreconditions,
        ));
    }

    // 1. Domain verification auto-population
    let domain_verification = autopopulate_domain_verification(opts)?;

    let core_controller_keys = canonical_controller_keys(opts)?;

    // ------------------------------------------------------------
    // 2a. Relationship validation (spec-enforced)
    // ------------------------------------------------------------

    fn vm_exists(id: &str, vms: &[CoreVerificationMethod]) -> bool {
        vms.iter().any(|vm| vm.id == id)
    }

    for k in &opts.authentication {
        if !vm_exists(k, &core_controller_keys) {
            return Err(DidCoreError::InvalidCanonicalState(
                CanonicalStateViolation::MissingAuthenticationMethod,
            ));
        }

        match vm_algorithm(k, &core_controller_keys) {
            Some(
                Algorithm::Ed25519
                | Algorithm::MlDsa87
                | Algorithm::SlhDsaSha2_256s
                | Algorithm::P256
                | Algorithm::Secp256k1,
            ) => {}
            _ => {
                return Err(DidCoreError::InvalidCanonicalState(
                    CanonicalStateViolation::InvalidAuthenticationAlgorithm,
                ));
            }
        }
    }

    for k in &opts.assertion {
        if !vm_exists(k, &core_controller_keys) {
            return Err(DidCoreError::InvalidCanonicalState(
                CanonicalStateViolation::MissingAssertionMethod,
            ));
        }

        match vm_algorithm(k, &core_controller_keys) {
            Some(
                Algorithm::Ed25519
                | Algorithm::MlDsa87
                | Algorithm::P256
                | Algorithm::SlhDsaSha2_128s
                | Algorithm::SlhDsaSha2_256s,
            ) => {}
            _ => {
                return Err(DidCoreError::InvalidCanonicalState(
                    CanonicalStateViolation::InvalidAssertionAlgorithm,
                ));
            }
        }
    }

    // keyAgreement: X25519 | ML-KEM-768 | ML-KEM-1024
    for k in &opts.key_agreement {
        if !vm_exists(k, &core_controller_keys) {
            return Err(DidCoreError::InvalidCanonicalState(
                CanonicalStateViolation::MissingKeyAgreementMethod,
            ));
        }

        match vm_algorithm(k, &core_controller_keys) {
            Some(Algorithm::X25519 | Algorithm::MlKem768 | Algorithm::MlKem1024) => {}
            _ => {
                return Err(DidCoreError::InvalidCanonicalState(
                    CanonicalStateViolation::InvalidKeyAgreementAlgorithm,
                ));
            }
        }
    }

    // Invocation is projected from updatePolicy. Validate any caller-supplied
    // relationship references anyway so contradictory input cannot be hidden
    // by that projection.
    for k in &opts.invocation {
        if !vm_exists(k, &core_controller_keys) {
            return Err(DidCoreError::InvalidCanonicalState(
                CanonicalStateViolation::MissingInvocationMethod,
            ));
        }
    }

    // 3. Core services (JSON -> canonical bytes)
    let core_services = map_services(&opts.services)?;

    // 3a. For multiple controllers, sort them to ensure a canonical order
    let mut controllers = opts.controller.clone();
    controllers.sort();

    let update_policy = CoreUpdatePolicy {
        allowed_verification_methods: opts.allowed_verification_methods.clone(),
        threshold: opts.threshold,
    };
    let projection_hash = if format == CoreFormat::ProjectionBound {
        projection_binding_hash(&ProjectionBinding {
            context: &default_context(),
            also_known_as: &opts.also_known_as,
            hardware_bound: opts.hardware_bound,
            biometric_protected: opts.biometric_protected,
            user_verification_method: opts.user_verification_method.as_deref(),
            device_model: opts.device_model.as_deref(),
            key_history: &[],
            domain_verification: &domain_verification,
            eudi_level_of_assurance: None,
            eudi_schema_version: None,
        })?
    } else {
        [0; 32]
    };

    // 4. Build DidCore
    let core = DidCore {
        id: opts.id.clone(),
        sequence: opts.sequence,
        controller: controllers,
        controller_keys: core_controller_keys.clone(),
        authentication: opts.authentication.clone(),
        assertion: opts.assertion.clone(),
        key_agreement: opts.key_agreement.clone(),
        services: core_services,
        projection_hash,
        nonce: opts.nonce.clone(),
        update_policy,
        prev: opts.prev.clone(),
    };

    if opts.sequence == 1 && checked_genesis_identifier(&core)? != opts.id {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::GenesisIdentifierMismatch,
        ));
    }

    // 5. Canonical CBOR + CID
    let core_cbor = zeroize::Zeroizing::new(encode_core(&core, format)?);
    let core_cid = compute_core_bytes_cid(&core_cbor);

    // Core attestations over the canonical snapshot
    let core_attestations = sign_encoded_core(
        &core_cbor,
        &core_controller_keys,
        &opts.allowed_verification_methods,
        core.update_policy.threshold,
        &key_lookup,
    )?;

    let attestations: Vec<JsonAttestation> = core_attestations
        .into_iter()
        .map(|a| JsonAttestation {
            alg: a.algorithm,
            vm: a.verification_method,
            sig: a.signature,
        })
        .collect();

    // Optional ES256 DataIntegrityProof over the core CID
    let mut data_integrity_proof: Option<DataIntegrityProof> = None;

    // find first P-256 VM in assertion
    let p256_vmid = opts
        .controller_keys
        .iter()
        .find(|vm| {
            matches!(
                vm.algorithm.as_deref(),
                Some("P-256" | "P256" | "p256" | "ES256")
            ) && opts.assertion.contains(&vm.id)
        })
        .map(|vm| vm.id.clone());

    if let Some(vm_id) = p256_vmid.filter(|_| format == CoreFormat::ProjectionBound) {
        let created = opts
            .created
            .as_deref()
            .ok_or(DidCoreError::InvalidCanonicalState(
                CanonicalStateViolation::MissingProofCreated,
            ))?;

        if let Some(privkey) = key_lookup(&vm_id).map(zeroize::Zeroizing::new) {
            let proof =
                reallyme_data_integrity::suites::es256_jws_cid_2025::sign_es256_jws_cid_2025(
                    &core_cid, &privkey, &vm_id, created,
                )
                .map_err(|source| {
                    DidCoreError::from_component(source, DidCoreError::InternalInvariant)
                })?;

            data_integrity_proof = Some(proof);
        }
    }

    let verification_method =
        canonicalize_projection_verification_methods(&opts.controller_keys, &core_controller_keys)?;

    // DIDDocument projection
    let doc = project_from_encoded_core(
        DocumentProjection {
            core: &core,
            core_cid: &core_cid,

            also_known_as: opts.also_known_as.clone(),
            hardware_bound: opts.hardware_bound,
            biometric_protected: opts.biometric_protected,
            user_verification_method: opts.user_verification_method.clone(),
            device_model: opts.device_model.clone(),

            key_history: vec![],
            verification_method,

            capability_invocation: match format {
                CoreFormat::PublicV1 => crate::wire::invocation_from_core_bytes(&core_cbor)
                    .map_err(|_| DidCoreError::PolicyViolation)?,
                CoreFormat::ProjectionBound => opts.allowed_verification_methods.clone(),
            },

            domain_verification,
            attestations,
            data_integrity_proof,
            eudi_level_of_assurance: None,
            eudi_schema_version: None,
        },
        &core_cbor,
    )?;

    let mut core_cbor = core_cbor;
    Ok(CreateResult {
        document: doc,
        core_cbor: core::mem::take(&mut *core_cbor),
        core_cid,
    })
}
