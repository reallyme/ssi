// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::canonical::encode_core;
use crate::canonical::json_to_cbor_value;
use crate::core::CoreFormat;
use crate::core::{
    CanonicalService, CoreVerificationMethod, DidCore, UpdatePolicy as CoreUpdatePolicy,
};
use crate::document::{default_context, project_from_encoded_core, DocumentProjection};
use crate::error::{CanonicalStateViolation, DidCoreError};
use crate::hashing::compute_core_bytes_cid;
use crate::projection_binding::{projection_binding_hash, ProjectionBinding};
use crate::signing::sign_encoded_core;
use crate::validate::{validate_public_did_document, DomainVerificationEnv};

use core::str::FromStr;
use identity_core_primitives::algorithm_map::alg_to_did_alg_str;
use identity_core_primitives::Algorithm;

use reallyme_did_types::{
    Attestation as JsonAttestation, DIDDocument, DNSBinding, DataIntegrityProof,
    DomainVerification, VerificationMethod as JsonVerificationMethod, WellKnownBinding,
};

// helpers
fn vm_algorithm(id: &str, vms: &[CoreVerificationMethod]) -> Option<Algorithm> {
    vms.iter().find(|vm| vm.id == id).map(|vm| vm.algorithm)
}

fn canonicalize_projection_verification_methods(
    input: &[JsonVerificationMethod],
    core_keys: &[CoreVerificationMethod],
) -> Result<Vec<JsonVerificationMethod>, DidCoreError> {
    let mut out = Vec::new();
    out.try_reserve_exact(input.len()).map_err(|_| {
        DidCoreError::InvalidCanonicalState(crate::error::CanonicalStateViolation::CborEncoding)
    })?;

    for vm in input {
        let core_vm = core_keys.iter().find(|core_vm| core_vm.id == vm.id).ok_or(
            DidCoreError::InvalidCanonicalState(
                CanonicalStateViolation::InvalidCreatePreconditions,
            ),
        )?;

        let mut projected = vm.clone();
        projected.vm_type = "Multikey".into();
        projected.algorithm = Some(alg_to_did_alg_str(core_vm.algorithm).to_owned());
        out.push(projected);
    }

    out.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    Ok(out)
}

include!("generated/section_01_result_api.rs");

include!("generated/section_01_models_api.rs");

fn map_services(in_services: &[ServiceInput]) -> Result<Vec<CanonicalService>, DidCoreError> {
    let mut out = Vec::new();

    for s in in_services {
        let service_endpoint = json_to_cbor_value(&s.service_endpoint)?;

        out.push(CanonicalService {
            id: s.id.clone(),
            service_type: s.service_type.clone(),
            service_endpoint: std::sync::Arc::new(service_endpoint),
        });
    }

    Ok(out)
}

fn autopopulate_domain_verification(
    opts: &CreateOptions,
) -> Result<Vec<DomainVerification>, DidCoreError> {
    let mut out = Vec::new();

    for dv in &opts.domain_verification {
        let method = dv.method.to_lowercase();

        match (method.as_str(), dv.preset.as_ref()) {
            ("dns", Some(DomainVerificationPreset::DidMeDefault)) => {
                out.push(DomainVerification {
                    verification_type: "DnsTxtVerification".into(),
                    method: "dns".into(),
                    domain: dv.domain.clone(),
                    dns: Some(DNSBinding {
                        record_name: "_did".into(),
                        txt_value: opts.id.clone(),
                    }),
                    wellknown: None,
                });
            }

            ("dns", Some(DomainVerificationPreset::DidConfiguration)) => {
                out.push(DomainVerification {
                    verification_type: "DnsTxtVerification".into(),
                    method: "dns".into(),
                    domain: dv.domain.clone(),
                    dns: Some(DNSBinding {
                        record_name: "_did".into(),
                        txt_value: opts.id.clone(),
                    }),
                    wellknown: None,
                });
            }

            ("wellknown", Some(DomainVerificationPreset::DidMeDefault)) => {
                out.push(DomainVerification {
                    verification_type: "HttpsWellKnownVerification".into(),
                    method: "wellknown".into(),
                    domain: dv.domain.clone(),
                    dns: None,
                    wellknown: Some(WellKnownBinding {
                        uri: "/.well-known/did-configuration.json".into(),
                        content: opts.id.clone(),
                    }),
                });
            }

            ("wellknown", Some(DomainVerificationPreset::DidConfiguration)) => {
                out.push(DomainVerification {
                    verification_type: "HttpsWellKnownVerification".into(),
                    method: "wellknown".into(),
                    domain: dv.domain.clone(),
                    dns: None,
                    wellknown: Some(WellKnownBinding {
                        uri: "/.well-known/did-configuration.json".into(),
                        content: opts.id.clone(),
                    }),
                });
            }

            _ => {
                return Err(DidCoreError::InvalidCanonicalState(
                    CanonicalStateViolation::UnsupportedDomainVerification,
                ))
            }
        }
    }

    Ok(out)
}
