// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Single-use, expiring, server-issued value store.
//!
//! This crate provides one small abstraction shared across ReallyMe protocol
//! layers: a store of opaque values that are issued once, expire, and may be
//! consumed exactly once. It backs replay protection for DPoP `jti`, wallet
//! attestation `jti`, OpenID4VCI credential nonces (`c_nonce`), and OpenID4VP
//! request nonces, so those consumers do not each reimplement the same policy.
//!
//! On native targets the in-memory store can use the operating-system wall
//! clock and a process-monotonic clock. For browser or bare Wasm, construct it
//! with [`InMemorySingleUseStore::with_clock_and_limits`] and supply a trusted
//! [`SingleUseClock`] with both Unix and monotonic seconds. The Cargo features
//! select the consumer lane; the target determines system-clock availability.

mod store;

/// Generated-message commands for an explicitly configured local replay store.
pub mod replay;

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use store::SystemSingleUseClock;
pub use store::{
    InMemorySingleUseStore, SingleUseClock, SingleUseError, SingleUseNamespace, SingleUseResult,
    SingleUseStore, SingleUseTime, DEFAULT_MAX_SINGLE_USE_TTL_SECS,
};
