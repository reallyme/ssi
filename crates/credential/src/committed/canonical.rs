// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical credential signing representation.
//!
//! The package-owned credential crate is the sole canonicalization authority.
//! This adapter keeps the established VC-core error boundary while delegating
//! the representation itself, preventing protocol adapters from signing a
//! subtly different credential graph.

use crate::committed::{error::VcError, model::CredentialEnvelope};

include!("generated/canonical_operations_api.rs");

fn canonical_credential_bytes_impl(envelope: &CredentialEnvelope) -> Result<Vec<u8>, VcError> {
    crate::validate_credential_unsigned_envelope(envelope)
        .map_err(|source| VcError::from_component(source, VcError::InvalidCredential))?;
    crate::credential_signing_payload(envelope)
        .map_err(|source| VcError::from_component(source, VcError::Canonicalization))
}
