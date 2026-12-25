// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::{DNSBinding, DomainVerification, WellKnownBinding};
use reallyme_ssi_proto::generated::proto::meid::did::v1::{
    domain_verification::Binding, DNSBinding as PbDnsBinding,
    DomainVerification as PbDomainVerification, WellKnownBinding as PbWellKnownBinding,
};

use crate::did::DidProtoCodecError;

include!("generated/domain_verification_operations_api.rs");

fn domain_to_proto_impl(
    d: &DomainVerification,
) -> Result<PbDomainVerification, DidProtoCodecError> {
    let binding = match d.method.as_str() {
        "dns" => d
            .dns
            .as_ref()
            .filter(|_| d.wellknown.is_none())
            .map(|dns| {
                Binding::Dns(Box::new(PbDnsBinding {
                    record_name: dns.record_name.clone().into(),
                    txt_value: dns.txt_value.clone().into(),
                }))
            })
            .ok_or(DidProtoCodecError::InvalidDomainVerification)?,
        "wellknown" => d
            .wellknown
            .as_ref()
            .filter(|_| d.dns.is_none())
            .map(|wellknown| {
                Binding::WellKnown(Box::new(PbWellKnownBinding {
                    uri: wellknown.uri.clone().into(),
                    content: wellknown.content.clone().into(),
                }))
            })
            .ok_or(DidProtoCodecError::InvalidDomainVerification)?,
        _ => return Err(DidProtoCodecError::InvalidDomainVerification),
    };

    Ok(PbDomainVerification {
        r#type: d.verification_type.clone().into(),
        domain: d.domain.clone().into(),
        method: d.method.clone().into(),
        binding: Some(binding),
        proof_url: None,
    })
}

fn domain_from_proto_impl(
    p: &PbDomainVerification,
) -> Result<DomainVerification, DidProtoCodecError> {
    // The legacy binding has no field for an external proof reference.
    if p.proof_url.is_some() {
        return Err(DidProtoCodecError::InvalidDomainVerification);
    }
    let (dns, wellknown) = match (p.method.as_ref(), p.binding.as_ref()) {
        ("dns", Some(Binding::Dns(dns))) => (
            Some(DNSBinding {
                record_name: dns.record_name.as_ref().to_owned(),
                txt_value: dns.txt_value.as_ref().to_owned(),
            }),
            None,
        ),
        ("wellknown", Some(Binding::WellKnown(wellknown))) => (
            None,
            Some(WellKnownBinding {
                uri: wellknown.uri.as_ref().to_owned(),
                content: wellknown.content.as_ref().to_owned(),
            }),
        ),
        _ => return Err(DidProtoCodecError::InvalidDomainVerification),
    };

    Ok(DomainVerification {
        verification_type: p.r#type.as_ref().to_owned(),
        method: p.method.as_ref().to_owned(),
        domain: p.domain.as_ref().to_owned(),
        dns,
        wellknown,
    })
}
