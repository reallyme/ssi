// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/credential/v1/signed_credential_transport.proto. DO NOT EDIT.

use super::proto::identity::credential::v1::SignedCredentialTransport;

impl SignedCredentialTransport {
    /// Historical CBOR map key for `vc_canon`.
    pub const CBOR_KEY_VC_CANON: &str = "vc_canon";
    /// Historical CBOR map key for `verification_key`.
    pub const CBOR_KEY_VERIFICATION_KEY: &str = "verification_key";
    /// Historical CBOR map key for `sig`.
    pub const CBOR_KEY_SIG: &str = "sig";
    /// Maximum byte length of a historical CBOR map key.
    pub const MAX_CBOR_KEY_BYTES: usize = 16;
}
