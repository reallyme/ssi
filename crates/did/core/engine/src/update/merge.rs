// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::update::error::UpdateError;
use reallyme_did_types::{DNSBinding, DomainVerification, Service, WellKnownBinding};

include!("generated/merge_operations_api.rs");

fn merge_services_impl(old: &[Service], new: Option<Vec<Service>>) -> Vec<Service> {
    match new {
        Some(v) => v,
        None => old.to_vec(),
    }
}

fn merge_domain_verification_impl(
    did: &str,
    old: &[DomainVerification],
    new: Option<&[DomainVerification]>,
) -> Result<Vec<DomainVerification>, UpdateError> {
    let src = match new {
        None => old,
        Some(v) => v,
    };

    let mut out = Vec::new();

    for dv in src {
        match dv.method.as_str() {
            "dns" => {
                out.push(DomainVerification {
                    verification_type: "DnsTxtVerification".into(),
                    method: "dns".into(),
                    domain: dv.domain.clone(),
                    dns: Some(DNSBinding {
                        record_name: "_did".into(),
                        txt_value: did.into(),
                    }),
                    wellknown: None,
                });
            }
            "wellknown" => {
                out.push(DomainVerification {
                    verification_type: "HttpsWellKnownVerification".into(),
                    method: "wellknown".into(),
                    domain: dv.domain.clone(),
                    dns: None,
                    wellknown: Some(WellKnownBinding {
                        uri: "/.well-known/did-configuration.json".into(),
                        content: did.into(),
                    }),
                });
            }
            _ => return Err(UpdateError::InvalidDomainVerification),
        }
    }

    Ok(out)
}
