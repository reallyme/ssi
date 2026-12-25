// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public facade for ReallyMe identity primitives.
//!
//! The facade mounts each support crate under a stable identity path instead of
//! glob-re-exporting its symbols. That keeps public API ownership explicit while
//! preserving the ergonomic module paths used by protocol, wallet, and SDK
//! repositories.

/// QEAA compliance metadata and audit evidence validation.
pub mod audit;

/// Credential claim registries and disclosure validation.
pub mod claims;

/// Bounded compression helpers for identity envelope payloads.
pub mod compression;

/// Cross-repository identity stack contracts.
pub mod common;

include!("generated/lib_symbols_api.rs");

/// Credential issuance, envelope model, and validation.
pub mod credential;

/// DID document generation, validation, update, and protobuf transport helpers.
pub mod did;

/// Credential or presentation delivery artifact helpers.
pub mod delivery;

/// Credential envelope formats used by issuance and presentation protocols.
pub mod envelopes;

/// EUDI Wallet Relying Party registration, WRPRC, and WRPAC profiles.
pub mod eudi;

/// Identity-core public boundary contracts.
pub mod identity_core;

/// Credential status-list models and verification policy.
pub mod status;

/// Verifiable Presentation models and reusable presentation helpers.
pub mod presentation;

/// Trust evaluation, X.509, and trust protobuf helpers.
pub mod trust;
