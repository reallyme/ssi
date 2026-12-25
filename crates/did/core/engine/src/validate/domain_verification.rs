// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::DomainVerification;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use zeroize::Zeroizing;

include!("generated/domain_verification_models_api.rs");

impl From<DomainVerificationError> for IdentityCoreErrorReason {
    fn from(error: DomainVerificationError) -> Self {
        match error {
            DomainVerificationError::MissingDnsBinding
            | DomainVerificationError::MissingWellKnownBinding
            | DomainVerificationError::MissingDnsResponse
            | DomainVerificationError::MissingWellKnownResponse => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOMAIN
            }
            DomainVerificationError::ResolveTxtUnavailable
            | DomainVerificationError::FetchUrlUnavailable
            | DomainVerificationError::ResolveTxtFailed
            | DomainVerificationError::FetchUrlFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            DomainVerificationError::InvalidWellKnownJson => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
            }
            DomainVerificationError::InvalidWellKnownUri => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOMAIN
            }
            DomainVerificationError::UnsupportedMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT
            }
            DomainVerificationError::InvalidDomain | DomainVerificationError::BindingMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOMAIN
            }
        }
    }
}

include!("generated/domain_verification_boundary_api.rs");

include!("generated/domain_verification_symbols_api.rs");

const MAX_DOMAIN_LEN: usize = 253;
const MAX_DOMAIN_LABEL_LEN: usize = 63;

include!("generated/domain_verification_operations_api.rs");

fn validate_domain_entry_impl(
    dv: &DomainVerification,
    doc: &DidDocumentViewForDV<'_>,
    env: &DomainVerificationEnv<'_>,
) -> Result<bool, DomainVerificationError> {
    if !is_valid_dns_host_name(&dv.domain) {
        return Err(DomainVerificationError::InvalidDomain);
    }

    match dv.method.as_str() {
        // ------------------------------------------------------------
        // DNS TXT verification
        // ------------------------------------------------------------
        "dns" => {
            let dns = dv
                .dns
                .as_ref()
                .ok_or(DomainVerificationError::MissingDnsBinding)?;

            if dns.record_name != DID_DNS_RECORD_NAME || dns.txt_value != doc.id {
                return Err(DomainVerificationError::BindingMismatch);
            }

            let resolve = env
                .resolve_txt
                .ok_or(DomainVerificationError::ResolveTxtUnavailable)?;

            let record_name = Zeroizing::new(format!("{DID_DNS_RECORD_NAME}.{}", dv.domain));
            let records = Zeroizing::new(resolve(&record_name)?);
            Ok(records.iter().any(|r| r.trim() == dns.txt_value))
        }

        // ------------------------------------------------------------
        // HTTPS well-known verification
        // ------------------------------------------------------------
        "wellknown" => {
            let wk = dv
                .wellknown
                .as_ref()
                .ok_or(DomainVerificationError::MissingWellKnownBinding)?;

            if wk.uri != DID_WELL_KNOWN_PATH {
                return Err(DomainVerificationError::InvalidWellKnownUri);
            }
            if wk.content != doc.id {
                return Err(DomainVerificationError::BindingMismatch);
            }

            // DIF Domain Linkage requires a signed Domain Linkage Credential.
            // Treating an unsigned JSON object as equivalent creates a false
            // authentication signal. This boundary has no Domain Linkage
            // Credential verifier and therefore rejects the method.
            let _unused_fetcher = env.fetch_url;
            Err(DomainVerificationError::UnsupportedMethod)
        }

        _ => Err(DomainVerificationError::UnsupportedMethod),
    }
}

fn is_valid_dns_host_name_impl(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return false;
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > MAX_DOMAIN_LABEL_LEN
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return false;
        }
        label_count = label_count.saturating_add(1);
        last_label = label;
    }

    // A numeric final label would make the name an IPv4-like literal.
    label_count >= 2 && !last_label.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
#[path = "domain_verification_proto_error_tests.rs"]
mod proto_error_tests;
