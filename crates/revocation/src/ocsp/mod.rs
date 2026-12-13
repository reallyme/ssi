// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encode OCSP requests and verify supplied DER responses under local policy.
//!
//! Enable `ocsp-openssl` on native targets to verify response signatures and
//! responder authorization. The caller supplies the already trusted issuing
//! certificate, the certificate whose status is being checked, and the
//! verification time. This module performs no retrieval.

mod checker;
mod encode_request;
mod error;
mod limits;
#[cfg(all(feature = "ocsp-openssl", not(target_arch = "wasm32")))]
mod native;
mod parse;
mod receipt;
mod status;

#[cfg(test)]
mod checker_tests;
#[cfg(test)]
mod limits_tests;

pub use checker::OcspChecker;
pub use encode_request::{
    encode_ocsp_request_der, OcspRequestError, OcspRequestErrorReason, OCSP_REQUEST_MEDIA_TYPE,
    OCSP_REQUEST_NONCE_BYTES,
};
pub use error::OcspError;
pub use parse::{parse_ocsp_response_der, parse_ocsp_response_der_with_nonce};
pub use receipt::ParsedOcspResponse;
pub use status::{
    OcspCertStatus, OcspExtension, OcspPolicy, DEFAULT_MAX_OCSP_AGE_SECS, MAX_OCSP_NONCE_BYTES,
};
