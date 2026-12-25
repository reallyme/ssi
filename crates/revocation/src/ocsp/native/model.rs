// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ocsp::{OcspCertStatus, OcspExtension};

include!("generated/model_contracts_api.rs");

impl UnverifiedOcspResponse {
    pub(crate) fn new(
        issuer_key: Vec<u8>,
        serial: Vec<u8>,
        status: OcspCertStatus,
        this_update: u64,
        next_update: Option<u64>,
        response_nonce: Option<Vec<u8>>,
        extensions: Option<Vec<OcspExtension>>,
    ) -> Self {
        Self {
            issuer_key,
            serial,
            status,
            this_update,
            next_update,
            response_nonce,
            extensions,
        }
    }
}
