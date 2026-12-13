// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OpenSSL-backed certificate signature verification.

#[cfg(not(target_arch = "wasm32"))]
/// OpenSSL-backed RFC 3161 timestamp response verification.
pub mod timestamp;
mod verifier;

pub use verifier::OpenSslSignatureVerifier;
