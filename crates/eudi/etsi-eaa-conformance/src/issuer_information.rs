// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Structural validation for ETSI TS 119 472-3 `issuer_info` entries.
//!
//! Signature, certificate-path, and registration-certificate authentication
//! remain the caller's responsibility. This module only validates the
//! authenticated JSON value against the Part 3 registrar-dataset contract.

use reallyme_ssi_proto::generated::legacy_json::{LegacyJsonObject, LegacyJsonValue};
use url::Url;

const REGISTRAR_DATASET_FORMAT: &str = "registrar_dataset";
const REGISTRATION_CERTIFICATE_FORMAT: &str = "registration_cert";
// The public input can be constructed directly from protobuf. Admit only
// complete JSON trees with unique keys before reading profile members.
const MAX_ENTRY_DEPTH: u8 = 64;
const MAX_ENTRY_NODES: usize = 65_536;
const MAX_ISSUER_INFORMATION_ENTRIES: usize = 32;
const MAX_FORMAT_BYTES: usize = 128;
const MAX_REGISTRAR_DATASET_MEMBERS: usize = 64;
const MAX_SERVICE_DESCRIPTIONS: usize = 32;
const MAX_PROVIDED_ATTESTATIONS: usize = 128;
const MAX_TEXT_BYTES: usize = 2_048;

include!("generated/issuer_information_models_api.rs");

include!("generated/issuer_information_domain_api.rs");

include!("generated/issuer_information_methods_api.rs");

impl IssuerInformationError {
    const fn new(reason: IssuerInformationErrorReason) -> Self {
        Self { reason }
    }

    const fn reason_impl(self) -> IssuerInformationErrorReason {
        self.reason
    }
}

impl IssuerInformationSummary {
    const fn registrar_dataset_count_impl(self) -> u16 {
        self.registrar_dataset_count
    }

    const fn registration_certificate_count_impl(self) -> u16 {
        self.registration_certificate_count
    }

    const fn provided_attestation_count_impl(self) -> u16 {
        self.provided_attestation_count
    }

    const fn registration_certificate_present_impl(self) -> bool {
        self.registration_certificate_count != 0
    }
}

include!("generated/issuer_information_operations_api.rs");

fn validate_issuer_information_impl(
    entries: &[IssuerInformationEntry<'_>],
) -> core::result::Result<IssuerInformationSummary, IssuerInformationError> {
    validate_issuer_information_for(entries, false)
}

fn validate_eu_issuer_information_impl(
    entries: &[IssuerInformationEntry<'_>],
) -> core::result::Result<IssuerInformationSummary, IssuerInformationError> {
    validate_issuer_information_for(entries, true)
}

fn validate_issuer_information_for(
    entries: &[IssuerInformationEntry<'_>],
    require_registration_certificate: bool,
) -> Result<IssuerInformationSummary, IssuerInformationError> {
    if entries.is_empty() {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::EmptyIssuerInformation,
        ));
    }
    if entries.len() > MAX_ISSUER_INFORMATION_ENTRIES {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::ResourceLimitExceeded,
        ));
    }

    let mut registrar_dataset_count = 0_u16;
    let mut registration_certificate_count = 0_u16;
    let mut provided_attestation_count = 0_u16;
    for entry in entries {
        validate_text(entry.format, MAX_FORMAT_BYTES).map_err(|_| {
            IssuerInformationError::new(IssuerInformationErrorReason::InvalidFormat)
        })?;
        if !entry.data.is_well_formed(MAX_ENTRY_DEPTH, MAX_ENTRY_NODES) {
            return Err(IssuerInformationError::new(
                IssuerInformationErrorReason::InvalidFormat,
            ));
        }
        match entry.format {
            REGISTRAR_DATASET_FORMAT if !require_registration_certificate => {
                let count = validate_registrar_dataset(entry.data)?;
                registrar_dataset_count =
                    registrar_dataset_count.checked_add(1).ok_or_else(|| {
                        IssuerInformationError::new(
                            IssuerInformationErrorReason::ResourceLimitExceeded,
                        )
                    })?;
                provided_attestation_count = provided_attestation_count
                    .checked_add(count)
                    .ok_or_else(|| {
                        IssuerInformationError::new(
                            IssuerInformationErrorReason::ResourceLimitExceeded,
                        )
                    })?;
            }
            REGISTRATION_CERTIFICATE_FORMAT => {
                if entry.data.is_null()
                    || (require_registration_certificate
                        && entry
                            .data
                            .as_str()
                            .is_none_or(|value| value.trim().is_empty()))
                {
                    return Err(IssuerInformationError::new(
                        IssuerInformationErrorReason::InvalidRegistrationCertificate,
                    ));
                }
                registration_certificate_count = registration_certificate_count
                    .checked_add(1)
                    .ok_or_else(|| {
                        IssuerInformationError::new(
                            IssuerInformationErrorReason::ResourceLimitExceeded,
                        )
                    })?;
            }
            _ => {}
        }
    }
    if require_registration_certificate && registration_certificate_count == 0 {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::InvalidRegistrationCertificate,
        ));
    }
    if !require_registration_certificate && registrar_dataset_count == 0 {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::MissingRegistrarDataset,
        ));
    }

    Ok(IssuerInformationSummary {
        registrar_dataset_count,
        registration_certificate_count,
        provided_attestation_count,
    })
}

fn validate_registrar_dataset(data: &LegacyJsonValue) -> Result<u16, IssuerInformationError> {
    let object = data.as_object().ok_or_else(|| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidRegistrarDataset)
    })?;
    if object.is_empty() {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::InvalidRegistrarDataset,
        ));
    }
    if object.len() > MAX_REGISTRAR_DATASET_MEMBERS {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::ResourceLimitExceeded,
        ));
    }

    validate_identifier(required_member(object, "identifier")?)?;
    validate_service_descriptions(required_member(object, "srvDescription")?)?;
    validate_registry_uri(required_member(object, "registryURI")?)?;
    validate_provided_attestations(required_member(object, "providesAttestations")?)
}

fn validate_identifier(value: &LegacyJsonValue) -> Result<(), IssuerInformationError> {
    let identifier = value.as_object().ok_or_else(|| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidIdentifier)
    })?;
    let kind = string_member(
        identifier,
        "type",
        IssuerInformationErrorReason::InvalidIdentifier,
    )?;
    validate_absolute_uri(kind).map_err(|_| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidIdentifier)
    })?;
    let value = string_member(
        identifier,
        "identifier",
        IssuerInformationErrorReason::InvalidIdentifier,
    )?;
    validate_text(value, MAX_TEXT_BYTES)
        .map_err(|_| IssuerInformationError::new(IssuerInformationErrorReason::InvalidIdentifier))
}

fn validate_service_descriptions(value: &LegacyJsonValue) -> Result<(), IssuerInformationError> {
    let descriptions = value.as_array().ok_or_else(|| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidServiceDescription)
    })?;
    if descriptions.is_empty() {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::InvalidServiceDescription,
        ));
    }
    if descriptions.len() > MAX_SERVICE_DESCRIPTIONS {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::ResourceLimitExceeded,
        ));
    }
    for description in descriptions {
        let description = description.as_object().ok_or_else(|| {
            IssuerInformationError::new(IssuerInformationErrorReason::InvalidServiceDescription)
        })?;
        let language = string_member(
            description,
            "lang",
            IssuerInformationErrorReason::InvalidServiceDescription,
        )?;
        if language.len() != 2 || !language.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return Err(IssuerInformationError::new(
                IssuerInformationErrorReason::InvalidServiceDescription,
            ));
        }
        let content = string_member(
            description,
            "content",
            IssuerInformationErrorReason::InvalidServiceDescription,
        )?;
        validate_text(content, MAX_TEXT_BYTES).map_err(|_| {
            IssuerInformationError::new(IssuerInformationErrorReason::InvalidServiceDescription)
        })?;
    }
    Ok(())
}

fn validate_registry_uri(value: &LegacyJsonValue) -> Result<(), IssuerInformationError> {
    let uri = value.as_str().ok_or_else(|| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidRegistryUri)
    })?;
    validate_absolute_uri(uri)
        .map_err(|_| IssuerInformationError::new(IssuerInformationErrorReason::InvalidRegistryUri))
}

fn validate_provided_attestations(value: &LegacyJsonValue) -> Result<u16, IssuerInformationError> {
    let attestations = value.as_array().ok_or_else(|| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidProvidedAttestation)
    })?;
    if attestations.len() > MAX_PROVIDED_ATTESTATIONS {
        return Err(IssuerInformationError::new(
            IssuerInformationErrorReason::ResourceLimitExceeded,
        ));
    }
    for attestation in attestations {
        let attestation = attestation.as_object().ok_or_else(|| {
            IssuerInformationError::new(IssuerInformationErrorReason::InvalidProvidedAttestation)
        })?;
        let format = string_member(
            attestation,
            "format",
            IssuerInformationErrorReason::InvalidProvidedAttestation,
        )?;
        validate_text(format, MAX_FORMAT_BYTES).map_err(|_| {
            IssuerInformationError::new(IssuerInformationErrorReason::InvalidProvidedAttestation)
        })?;
        let kind = string_member(
            attestation,
            "type",
            IssuerInformationErrorReason::InvalidProvidedAttestation,
        )?;
        validate_text(kind, MAX_TEXT_BYTES).map_err(|_| {
            IssuerInformationError::new(IssuerInformationErrorReason::InvalidProvidedAttestation)
        })?;
    }
    u16::try_from(attestations.len()).map_err(|_| {
        IssuerInformationError::new(IssuerInformationErrorReason::ResourceLimitExceeded)
    })
}

fn required_member<'a>(
    object: &'a LegacyJsonObject,
    name: &str,
) -> Result<&'a LegacyJsonValue, IssuerInformationError> {
    object.get(name).ok_or_else(|| {
        IssuerInformationError::new(IssuerInformationErrorReason::InvalidRegistrarDataset)
    })
}

fn string_member<'a>(
    object: &'a LegacyJsonObject,
    name: &str,
    reason: IssuerInformationErrorReason,
) -> Result<&'a str, IssuerInformationError> {
    object
        .get(name)
        .and_then(LegacyJsonValue::as_str)
        .ok_or_else(|| IssuerInformationError::new(reason))
}

fn validate_absolute_uri(value: &str) -> Result<(), IssuerInformationErrorReason> {
    validate_text(value, MAX_TEXT_BYTES)?;
    Url::parse(value)
        .map(|_| ())
        .map_err(|_| IssuerInformationErrorReason::InvalidRegistryUri)
}

fn validate_text(value: &str, max_bytes: usize) -> Result<(), IssuerInformationErrorReason> {
    if value.is_empty()
        || value.len() > max_bytes
        || value
            .chars()
            .any(|character| character.is_control() || character == '\u{202e}')
    {
        Err(IssuerInformationErrorReason::InvalidFormat)
    } else {
        Ok(())
    }
}
