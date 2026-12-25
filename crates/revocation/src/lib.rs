// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protocol-neutral credential revocation and suspension policy.
//!
//! This crate composes already-resolved status evidence. It does not fetch OCSP,
//! CRL, or StatusList resources and does not define HTTP protocol behavior.

mod cache;
mod composite;
mod error;
mod legacy_json;
mod model;

/// Local verification and status checking for OCSP responses.
pub mod ocsp;
mod presets;
mod statuslist;

/// Verification and status checking for issuer CRLs using OpenSSL.
#[cfg(feature = "crl-openssl")]
pub mod crl_openssl;

pub use cache::{
    InMemoryRevocationCache, RevocationEvidenceCache, DEFAULT_MAX_REVOCATION_CACHE_ENTRIES,
};
pub use composite::CompositeStatusChecker;
pub use error::{
    RevocationCacheError, RevocationPolicyError, RevocationRecordError, StatusCheckError,
};
pub use model::{
    CompositeRevocationPolicy, OcspPolicy, OcspStatusChecker, RevocationEvidenceMeta,
    RevocationSource, SoftFailMode, StatusChecker, DEFAULT_MAX_OCSP_AGE_SECS,
    DEFAULT_OCSP_ALLOWED_SKEW_SECS,
};
pub use presets::{eu_qtsp_x509, hybrid_fallback, vc_statuslist};
pub use reallyme_trust_x509::X509Certificate;
pub use statuslist::StatusListChecker;
