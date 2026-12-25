// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resource limits applied to untrusted did:me documents before semantic validation.
//!
//! Every limit is checked before any per-entry cryptographic or cross-reference
//! work so that hostile documents cannot force unbounded CPU or memory use.

include!("generated/limits_symbols_api.rs");
