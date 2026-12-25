// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use time::OffsetDateTime;

use crate::{X509Certificate, X509Error, X509PolicyFailure};

include!("generated/tsl_symbols_api.rs");

include!("generated/tsl_models_api.rs");

include!("generated/tsl_result_api.rs");

include!("generated/tsl_methods_api.rs");

impl TslValidationPolicy {
    fn eu_qualified_ca_impl(territory: impl Into<String>, validation_time: OffsetDateTime) -> Self {
        Self {
            required_territory: Some(territory.into()),
            required_service_type: Some(TslServiceType::CaQc),
            require_granted_status: true,
            require_ca_binding: true,
            validation_time,
            max_status_age_seconds: None,
        }
    }
}

include!("generated/tsl_operations_api.rs");

fn service_type_from_uri_impl(uri: &str) -> TslServiceType {
    match uri {
        TSL_SERVICE_TYPE_CA_QC => TslServiceType::CaQc,
        TSL_SERVICE_TYPE_OCSP_QC => TslServiceType::OcspQc,
        _ => TslServiceType::Other,
    }
}

fn service_status_from_uri_impl(uri: &str) -> TslServiceStatus {
    match uri {
        TSL_SERVICE_STATUS_GRANTED => TslServiceStatus::Granted,
        _ => TslServiceStatus::Other,
    }
}

fn evaluate_tsl_service_policy_for_ca_impl(
    service: &TslServicePolicyInput,
    ca_certificate: &X509Certificate,
    policy: &TslValidationPolicy,
) -> Result<(), X509Error> {
    validate_tsl_policy_metadata(service, policy)?;
    if policy.require_ca_binding {
        let is_ca = ca_certificate
            .basic_constraints
            .as_ref()
            .is_some_and(|constraints| constraints.ca)
            && ca_certificate
                .key_usage
                .as_ref()
                .is_some_and(|usage| usage.key_cert_sign);
        if !is_ca || !service_binds_certificate(service, ca_certificate)? {
            return Err(X509Error::PolicyFailed(
                X509PolicyFailure::TslCertificateBindingMismatch,
            ));
        }
    }

    Ok(())
}

fn validate_tsl_policy_metadata(
    service: &TslServicePolicyInput,
    policy: &TslValidationPolicy,
) -> Result<(), X509Error> {
    if let Some(required_territory) = &policy.required_territory {
        if &service.territory != required_territory {
            return Err(X509Error::PolicyFailed(
                X509PolicyFailure::TslTerritoryMismatch,
            ));
        }
    }
    if let Some(required_service_type) = &policy.required_service_type {
        if &service.service_type != required_service_type {
            return Err(X509Error::PolicyFailed(
                X509PolicyFailure::TslServiceTypeMismatch,
            ));
        }
    }
    if policy.require_granted_status && service.status != TslServiceStatus::Granted {
        return Err(X509Error::PolicyFailed(
            X509PolicyFailure::TslStatusNotGranted,
        ));
    }
    validate_tsl_status_time(service, policy)
}

fn validate_tsl_status_time(
    service: &TslServicePolicyInput,
    policy: &TslValidationPolicy,
) -> Result<(), X509Error> {
    let validation_time = policy.validation_time;
    if validation_time < service.status_start_time {
        return Err(X509Error::PolicyFailed(
            X509PolicyFailure::TslStatusNotEffective,
        ));
    }
    let Some(max_status_age_seconds) = policy.max_status_age_seconds else {
        return Ok(());
    };
    let elapsed = validation_time
        .unix_timestamp()
        .checked_sub(service.status_start_time.unix_timestamp())
        .ok_or(X509Error::PolicyFailed(
            X509PolicyFailure::TslStatusNotEffective,
        ))?;
    let elapsed_u64 = u64::try_from(elapsed)
        .map_err(|_| X509Error::PolicyFailed(X509PolicyFailure::TslStatusNotEffective))?;
    if elapsed_u64 > max_status_age_seconds {
        return Err(X509Error::PolicyFailed(X509PolicyFailure::TslStatusTooOld));
    }

    Ok(())
}

fn service_binds_certificate(
    service: &TslServicePolicyInput,
    certificate: &X509Certificate,
) -> Result<bool, X509Error> {
    if service.certificate_bindings.is_empty() {
        return Err(X509Error::PolicyFailed(
            X509PolicyFailure::TslCertificateBindingMissing,
        ));
    }

    Ok(service
        .certificate_bindings
        .iter()
        .any(|binding| binding_matches_certificate(binding, certificate)))
}

fn binding_matches_certificate(
    binding: &TslCertificateBinding,
    certificate: &X509Certificate,
) -> bool {
    let der_matches = binding
        .certificate_der
        .as_ref()
        .is_some_and(|certificate_der| certificate_der == &certificate.der);
    // A certificate's SubjectKeyIdentifier extension is self-asserted content;
    // matching it would let any certificate claim a trusted service's key.
    // Bind only against identifiers computed from the certificate's public key.
    let ski_matches = binding
        .subject_key_identifier
        .as_ref()
        .is_some_and(|binding_ski| {
            binding_ski.len() == TSL_KEY_IDENTIFIER_BYTES
                && certificate.matches_key_identifier(binding_ski)
        });

    der_matches || ski_matches
}
