// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated Buffa code boundary.
//!
//! Generated legacy enums use explicit numeric-default implementations. The
//! derivable-impls allowance stays on those generated package modules only.

/// Guarded compatibility projections for the existing mdoc JSON interface.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.credential.mdoc.legacy.v1.mod.rs"]
pub mod legacy_mdoc;

/// Canonical identity audit package.
pub const AUDIT_PROTO_PACKAGE: &str = "identity.audit.v1";

/// Canonical common identity-stack package.
pub const COMMON_PROTO_PACKAGE: &str = "reallyme.identity.common.v1";

/// Canonical identity credential package.
pub const CREDENTIAL_PROTO_PACKAGE: &str = "identity.credential.v1";

/// Canonical method-neutral DID package.
pub const DID_PROTO_PACKAGE: &str = "identity.did.v1";

/// Canonical did:me extension package.
pub const DID_ME_PROTO_PACKAGE: &str = "identity.did.me.v1";

/// Canonical identity-core error package.
pub const IDENTITY_CORE_PROTO_PACKAGE: &str = "reallyme.identity_core.v1";

/// Canonical identity presentation package.
pub const PRESENTATION_PROTO_PACKAGE: &str = "identity.presentation.v1";

/// Canonical identity status package.
pub const STATUS_PROTO_PACKAGE: &str = "identity.status.v1";

/// Canonical identity trust package.
pub const TRUST_PROTO_PACKAGE: &str = "identity.trust.v1";

#[allow(missing_docs)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/mod.rs"]
mod buffa;

#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.credential.v1.signed_credential_transport.__cbor.rs"]
mod signed_credential_transport_fields;

/// Guarded bindings generated from the upstream did:me document schema.
#[doc(hidden)]
#[allow(missing_docs)]
#[cfg(feature = "generated")]
#[path = "generated/guarded_did/meid.did.v1.mod.rs"]
pub mod guarded_did;

/// Generated encoding projection for existing claim commitments.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::derivable_impls
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.credential.legacy.v1.mod.rs"]
pub mod legacy_credential;

/// Generated encoding projections for the wallet delivery adapter.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.delivery.web.legacy.v1.mod.rs"]
pub mod legacy_wallet_delivery;

/// Generated encoding projections for SIOP ID-token claims.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.delivery.siop.legacy.v1.mod.rs"]
pub mod legacy_siop;

/// Generated encoding projections for OAuth Token Status List documents.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::derivable_impls
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.status.legacy.v1.mod.rs"]
pub mod legacy_token_status;

/// Generated encoding projections for OAuth authorization records.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::derivable_impls
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.oauth.legacy.v1.mod.rs"]
pub mod legacy_oauth;

/// Generated guarded JSON values shared by protocol compatibility adapters.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.json.legacy.v1.mod.rs"]
pub mod legacy_json;

/// Generated guarded ETSI JAdES header projections.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.trust.jades.legacy.v1.mod.rs"]
pub mod legacy_jades;

/// Generated encoding projection for existing DID diagnostics.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
// Buffa emits explicit enum defaults; keep that mechanical output intact.
#[allow(clippy::derivable_impls)]
#[path = "generated/buffa/identity.did.validation.legacy.v1.mod.rs"]
pub mod legacy_did_validation;

/// Generated encoding projection for existing DID core attestations.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::derivable_impls
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.did.attestation.legacy.v1.mod.rs"]
pub mod legacy_did_attestation;

/// Generated guarded did:me JSON compatibility projections.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.did.document.legacy.v1.mod.rs"]
pub mod legacy_did_document;

/// Generated encoding projection for the DID core's projection hash.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.did.projection.legacy.v1.mod.rs"]
pub mod legacy_did_projection;

/// Generated encoding projection for existing disclosure policies.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::derivable_impls
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.presentation.policy.legacy.v1.mod.rs"]
pub mod legacy_disclosure_policy;

/// Generated encoding projection for the shared Rust interoperability profile.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.profile.legacy.v1.mod.rs"]
pub mod legacy_profile;

/// Generated encoding projections for EUDI relying-party registration digests.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::derivable_impls
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.eudi.registration.legacy.v1.mod.rs"]
pub mod legacy_registration;

/// Generated encoding projection for existing revocation settings and metadata.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
// Buffa emits explicit enum defaults; keep that mechanical output intact.
#[allow(clippy::derivable_impls)]
#[path = "generated/buffa/identity.trust.revocation.legacy.v1.mod.rs"]
pub mod legacy_revocation;

/// Generated Buffa protobuf message types.
#[allow(missing_docs)]
#[cfg(feature = "generated")]
pub mod proto {
    pub use super::buffa::{identity, meid};

    pub mod reallyme {
        // Use Crypto's published contract while preserving the SSI import path.
        pub use super::super::buffa::reallyme::{identity, identity_core};
        pub use reallyme_crypto_proto::generated::proto::reallyme::crypto;
    }
}

/// Guarded owners for embedding the canonical error schema in private messages.
#[doc(hidden)]
#[allow(missing_docs)]
#[allow(
    clippy::derivable_impls,
    reason = "Generated numeric-default enums preserve their wire defaults."
)]
#[cfg(feature = "generated")]
#[path = "generated/guarded_common/reallyme.identity.common.v1.mod.rs"]
pub mod guarded_common;

/// Cleanup-compatible owners for the canonical public EUDI reports and requirements.
#[doc(hidden)]
#[allow(missing_docs)]
#[allow(
    clippy::derivable_impls,
    reason = "Generated numeric-default enums preserve their wire defaults."
)]
#[cfg(feature = "generated")]
#[path = "generated/guarded_eudi/identity.eudi.v1.mod.rs"]
pub mod guarded_eudi;
