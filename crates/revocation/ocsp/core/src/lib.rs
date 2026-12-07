// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility exports for shared OCSP policy and verification errors.

/// Typed OCSP evaluation errors.
pub mod error {
    pub use identity_revocation_core::ocsp::OcspError;
}

/// OCSP status model and policy controls.
pub mod model {
    pub use identity_revocation_core::ocsp::{
        OcspCertStatus, OcspExtension, OcspPolicy, DEFAULT_MAX_OCSP_AGE_SECS, MAX_OCSP_NONCE_BYTES,
    };
}

pub use error::OcspError;
pub use model::{
    OcspCertStatus, OcspExtension, OcspPolicy, DEFAULT_MAX_OCSP_AGE_SECS, MAX_OCSP_NONCE_BYTES,
};
