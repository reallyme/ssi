// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical ReallyMe identity protobuf bindings.
//!
//! This crate is message-only. Domain validation, bounded decoding, provider
//! policy, dispatch, and platform adapters belong to separate layers.

/// Verification-only memory-observation model.
#[cfg(all(kani, feature = "generated"))]
#[doc(hidden)]
pub mod model_optimization_barrier;

/// Generated protobuf boundary.
///
/// Buffa owns its internal bounds checks and emits arithmetic/index operations
/// mechanically. Keep the restriction-lint exception at this single generated
/// module boundary so hand-written protocol code remains covered.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub mod generated;

#[cfg(feature = "generated")]
mod guarded_bytes;
#[cfg(feature = "generated")]
pub use guarded_bytes::GuardedBytes;

#[cfg(feature = "generated")]
mod commitment_json_value;
#[cfg(feature = "generated")]
pub(crate) use commitment_json_value::deserialize_legacy_claim_path;

#[cfg(feature = "generated")]
mod guarded_json_string;
#[cfg(feature = "generated")]
#[doc(hidden)]
pub use commitment_json_value::CommitmentJsonValue;
#[cfg(feature = "generated")]
#[doc(hidden)]
pub use guarded_json_string::{GuardedJsonLabel, GuardedJsonString};

#[cfg(feature = "generated")]
mod legacy_policy_operand;

#[cfg(feature = "generated")]
mod legacy_json_bytes;

#[cfg(feature = "generated")]
mod legacy_siop_audience;

#[cfg(feature = "generated")]
mod legacy_status_bits;

#[cfg(feature = "generated")]
mod legacy_oauth_parameters;

#[cfg(feature = "generated")]
mod legacy_json_value;

#[cfg(feature = "generated")]
mod legacy_json_deserializer;

#[cfg(feature = "generated")]
mod legacy_present;

#[cfg(feature = "generated")]
mod legacy_service_reference;

#[cfg(feature = "generated")]
mod legacy_data_integrity;

#[cfg(feature = "generated")]
mod zeroize_credential;
#[cfg(feature = "generated")]
mod zeroize_eudi_pid;
#[cfg(feature = "generated")]
mod zeroize_status;

/// Stack-error adapters for identity-core-owned reason codes.
#[cfg(feature = "generated")]
pub mod stack_error;

#[cfg(feature = "generated")]
pub use zeroize_credential::{
    zeroize_credential_envelope, zeroize_credential_status, zeroize_credential_subject_identifier,
    zeroize_holder_binding, zeroize_issuer_identifier, zeroize_public_key_ref,
    zeroize_qeaa_compliance, zeroize_subject_private_bundle,
};
#[cfg(feature = "generated")]
pub use zeroize_eudi_pid::{
    zeroize_eudi_catalogue_document, zeroize_eudi_legal_person_pid,
    zeroize_eudi_natural_person_pid, zeroize_eudi_pid_allocation,
    zeroize_eudi_pid_issuance_authorization, zeroize_eudi_pid_revocation,
};
#[cfg(feature = "generated")]
pub use zeroize_status::zeroize_status_list;

#[cfg(feature = "generated")]
mod legacy_did_controller;

#[cfg(feature = "generated")]
mod legacy_crypto_algorithm;
#[cfg(feature = "generated")]
#[doc(hidden)]
pub use legacy_crypto_algorithm::MAX_LEGACY_POLICY_ALGORITHMS;
#[cfg(feature = "generated")]
mod legacy_enum;

#[cfg(feature = "generated")]
mod map_general_name_reason;

/// Fixed-size upstream failure metadata and stack envelope conversion.
#[cfg(feature = "generated")]
pub mod upstream_failure;

#[cfg(feature = "generated")]
mod legacy_wire_value;
