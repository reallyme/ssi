// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DID identity-core engine for canonical state, document projection, validation, and updates.

/// Core attestation types.
pub mod attestation;
/// Canonical CBOR conversion utilities.
pub mod canonical;
/// Canonical DID state types used by supported identity-core methods.
pub mod core;
/// DID document creation engine.
pub mod create;
/// DID document projection helpers.
pub mod document;
/// Core engine error types.
pub mod error;
/// Canonical core CID helpers.
pub mod hashing;
/// Core signature domain-separation helpers.
pub mod identifier;
/// Key generation and multikey conversion helpers.
pub mod keys;
/// Built-in DID profile definitions.
pub mod profile;
/// Commitment for DID Document projection fields outside the canonical core shape.
pub mod projection_binding;
/// Core attestation signing helpers.
pub mod signing;
/// DID document update engine.
pub mod update;
/// DID document validation engine.
pub mod validate;

pub use core::{CanonicalService, CoreVerificationMethod, DidCore, UpdatePolicy};

pub use canonical::Canonical;
pub use error::DidCoreError;
pub use hashing::{compute_core_cid, verify_core_cid};
pub use identifier::{
    core_signature_input, derive_identifier_payload, generate_did_me, genesis_binding_cbor,
    genesis_binding_from_core, genesis_identifier_for_core, is_valid_did_me, parse_did_me,
    verify_genesis_core_identifier, DidMeError, DidMeErrorReason, DidMeIdentifier,
    CORE_SIGNATURE_DOMAIN_TAG, GENESIS_DOMAIN_TAG, GENESIS_NONCE_LEN,
};

pub use attestation::CoreAttestation;
pub use signing::sign_core;

pub use document::{default_context, project_did_document, DocumentProjection};

pub use create::{
    create_engine, create_public_did_document, derive_genesis_identifier, CreateOptions,
    CreateResult, DomainVerificationInput, DomainVerificationPreset, ServiceInput,
};

pub use profile::{build_profile, DidProfile};

pub use update::{
    engine::update_public_did_document, update_engine, UpdateMetadata, UpdateOptions,
    UpdateRelationships,
};

pub use keys::{generate_keypair_for_algorithm, public_key_to_multikey_for_algorithm};

pub use validate::{
    validate_did_document, validate_did_document_consistency, validate_did_document_transition,
    validate_public_did_document, validate_public_did_document_transition, FullValidationResult,
};

pub use validate::DataIntegrityProofValidationResult;

mod wire;
pub use wire::{
    verify_core_history, CoreHistoryError, CoreHistoryErrorReason, DidMandatePolicy, MandateMethod,
    VerifiedCoreHead,
};
