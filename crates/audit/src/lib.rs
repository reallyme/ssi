// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protocol-neutral QEAA compliance metadata screening and audit evidence models.
//!
//! This crate owns local data-model constraints only. It does not fetch trusted
//! lists, verify certificate chains, evaluate signatures, make trust decisions,
//! perform protocol exchange, or record server audit trails. Callers pass
//! already-resolved trust and envelope evidence into this layer for
//! deterministic metadata screening. Passing this screen is not a trust,
//! signature, certificate-path, issuer, or status-verification result.

mod convert_provenance;
mod error;
mod map_provenance_error;
mod model;
mod provenance;
mod screen_text;
mod validate;
mod validate_decision_provenance;

pub use error::{QeaaComplianceError, QeaaField, QeaaInvalidReason};
pub use model::{
    AuditInfo, IdentityProofing, IdentityProofingLevel, IssuerCredential, IssuerCredentialKind,
    KeyManagement, KeyProtection, QeaaCompliance, QeaaMetadataPolicy, QeaaPolicies, QtspInfo,
    QtspRole, RevocationPolicy, Sha256Digest, StatusMethod, DEFAULT_MAX_STATUS_AGE_SECONDS,
    MAX_CERT_CHAIN_LEN, MAX_CERT_CHAIN_TOTAL_DER_BYTES, MAX_CERT_DER_BYTES, MAX_OID_COUNT,
    MAX_QEAA_TEXT_BYTES, MAX_STANDARD_COUNT, SHA256_DIGEST_LEN,
};
pub use provenance::{
    validate_verification_provenance, StandardsVersions, VerificationProvenance,
    VerificationProvenanceError, VerificationProvenanceField, VerificationResolvers,
    MAX_PROVENANCE_TEXT_BYTES,
};
pub use validate::{screen_qeaa_metadata, screen_qeaa_metadata_with_policy};
pub use validate_decision_provenance::{
    decode_decision_verification_provenance, validate_decision_verification_provenance,
    validate_observed_verification_binding, DecisionVerificationProvenanceError,
    MAX_DECISION_VERIFICATION_PROVENANCE_BYTES,
};
