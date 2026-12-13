// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility exports for shared OCSP verification and checking.

pub use identity_revocation_core::ocsp::{
    parse_ocsp_response_der, parse_ocsp_response_der_with_nonce, OcspChecker, ParsedOcspResponse,
};
