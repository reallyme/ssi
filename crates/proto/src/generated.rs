// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated Buffa code boundary.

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

/// Generated encoding projection for existing claim commitments.
#[doc(hidden)]
#[allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#[cfg(feature = "generated")]
#[path = "generated/buffa/identity.credential.legacy.v1.mod.rs"]
pub mod legacy_commitment;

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
