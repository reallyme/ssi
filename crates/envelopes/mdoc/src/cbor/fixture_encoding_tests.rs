// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// This declaration bridge retains the original helper's module path without
// substituting a test implementation for the production Codec encoder.
#[cfg(test)]
#[path = "fixture_encoding.rs"]
mod fixture_encoding;
#[cfg(test)]
pub(crate) use fixture_encoding::cbor_value_to_bytes;
