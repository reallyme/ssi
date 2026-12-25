// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate::diagnostic::{DidValidationCode, DidValidationIssue, DidValidationLocation};
use crate::validate::{
    validate_domain_entry, DidDocumentViewForDV, DomainVerificationEnv, DomainVerificationError,
};
use reallyme_did_types::DIDDocument;
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[path = "domain_response_json.rs"]
mod json;

include!("generated/domain_response_api.rs");

impl fmt::Debug for DomainResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DomainResponse([REDACTED])")
    }
}

impl Zeroize for DomainResponse {
    fn zeroize(&mut self) {
        for (mut name, mut records) in self.dns_txt.drain() {
            name.zeroize();
            records.zeroize();
        }
        for (mut url, mut body) in self.wellknown.drain() {
            url.zeroize();
            body.zeroize();
        }
    }
}

impl Drop for DomainResponse {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DomainResponse {}

include!("generated/domain_response_providers_api.rs");

fn validate_domain_response_impl(
    doc: &DIDDocument,
    response: &DomainResponse,
) -> (bool, Vec<DidValidationIssue>) {
    if doc.domain_verification.is_empty() {
        return (true, vec![]);
    }

    let resolve_txt = |domain: &str| -> Result<Vec<String>, DomainVerificationError> {
        response
            .dns_txt
            .get(domain)
            .cloned()
            .ok_or(DomainVerificationError::MissingDnsResponse)
    };

    let fetch_url = |url: &str| -> Result<String, DomainVerificationError> {
        response
            .wellknown
            .get(url)
            .cloned()
            .ok_or(DomainVerificationError::MissingWellKnownResponse)
    };

    let env = DomainVerificationEnv {
        resolve_txt: Some(&resolve_txt),
        fetch_url: Some(&fetch_url),
    };

    let view = DidDocumentViewForDV { id: &doc.id };
    let mut errors = Vec::new();

    for dv in &doc.domain_verification {
        match validate_domain_entry(dv, &view, &env) {
            Ok(true) => {}
            Ok(false) => errors.push(domain_issue(DidValidationCode::DomainVerificationFailed)),
            Err(_) => errors.push(domain_issue(
                DidValidationCode::DomainVerificationUnavailable,
            )),
        }
    }

    (errors.is_empty(), errors)
}

fn domain_issue(code: DidValidationCode) -> DidValidationIssue {
    DidValidationIssue::new(code, DidValidationLocation::DomainVerification)
}
