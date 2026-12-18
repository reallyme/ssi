// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/eudi/registration/legacy/v1/registration_input.proto.

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct JwksDocument {
    pub(super) keys: Vec<StrictValue>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct ProtectedHeader {
    alg: String,
    kid: String,
    pub(super) typ: Option<String>,
}
