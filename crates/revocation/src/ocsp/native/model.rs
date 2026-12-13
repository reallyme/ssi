// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ocsp::{OcspCertStatus, OcspExtension};

#[derive(Debug, Clone)]
pub(crate) struct UnverifiedOcspResponse {
    pub(crate) issuer_key: Vec<u8>,
    pub(crate) serial: Vec<u8>,
    pub(crate) status: OcspCertStatus,
    pub(crate) this_update: u64,
    pub(crate) next_update: Option<u64>,
    pub(crate) response_nonce: Option<Vec<u8>>,
    pub(crate) extensions: Option<Vec<OcspExtension>>,
}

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
