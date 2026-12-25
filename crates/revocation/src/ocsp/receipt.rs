// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::ZeroizeOnDrop;

use super::OcspCertStatus;

include!("generated/receipt_api.rs");

impl core::fmt::Debug for ParsedOcspResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ParsedOcspResponse([VERIFIED])")
    }
}

include!("generated/receipt_methods_api.rs");

impl ParsedOcspResponse {
    #[cfg(all(feature = "ocsp-openssl", not(target_arch = "wasm32")))]
    pub(super) fn new(
        issuer_key: Vec<u8>,
        certificate_sha256: [u8; 32],
        serial: Vec<u8>,
        status: OcspCertStatus,
        this_update: u64,
        next_update: Option<u64>,
        response_nonce: Option<Vec<u8>>,
    ) -> Self {
        Self {
            issuer_key,
            certificate_sha256,
            serial,
            status,
            this_update,
            next_update,
            response_nonce,
        }
    }

    const fn certificate_sha256_impl(&self) -> &[u8; 32] {
        &self.certificate_sha256
    }

    const fn status_impl(&self) -> OcspCertStatus {
        self.status
    }

    const fn this_update_impl(&self) -> u64 {
        self.this_update
    }

    const fn next_update_impl(&self) -> Option<u64> {
        self.next_update
    }

    fn serial_impl(&self) -> &[u8] {
        &self.serial
    }

    fn issuer_key_impl(&self) -> &[u8] {
        &self.issuer_key
    }

    fn response_nonce_impl(&self) -> Option<&[u8]> {
        self.response_nonce.as_deref()
    }
}
