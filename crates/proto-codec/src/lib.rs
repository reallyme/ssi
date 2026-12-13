// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded codecs and domain conversions for standards-level SSI protobufs.

mod map_claim_error;
mod map_forwarding_error;

/// Borrowed validation for transported authenticated credential claims.
pub mod claims;

/// Compression-error mapping owned by the SSI protobuf boundary.
pub mod compression;
/// DID document mappings and bounded protobuf transport.
pub mod did;
/// Exact-byte forwarding for received guarded protobuf frames.
pub mod forwarding;
/// Presentation mappings and bounded protobuf transport.
pub mod presentation;
