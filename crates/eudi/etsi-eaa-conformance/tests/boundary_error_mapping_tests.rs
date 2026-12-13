// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable shared error identities for the public EUDI validation boundaries.

use reallyme_etsi_eaa_conformance::catalogue::{
    AnnexViCatalogueBindingError, CatalogueSchemaDialectError,
};
use reallyme_etsi_eaa_conformance::{
    validate_attribute_catalogue_json, validate_issuer_information, ConformanceError,
    WalletAssuranceError,
};
use reallyme_ssi_proto::generated::proto::reallyme::{
    identity::common::v1::{IdentityStackError, IdentityStackErrorDomain},
    identity_core::v1::IdentityCoreErrorReason,
};

#[test]
fn conformance_failures_have_distinct_schema_reasons() {
    assert_eq!(
        IdentityCoreErrorReason::from(ConformanceError::InvalidMdocProfile),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_MDOC_PROFILE,
    );
    assert_ne!(
        IdentityCoreErrorReason::from(ConformanceError::InvalidMdocProfile),
        IdentityCoreErrorReason::from(ConformanceError::InvalidSdJwtProfile),
    );
    let stack = IdentityStackError::from(ConformanceError::InvalidMdocProfile);
    assert_eq!(
        stack.domain.as_known(),
        Some(IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_IDENTITY_CORE),
    );
    assert!(stack.correlation_id.is_empty());
}

#[test]
fn catalogue_and_issuer_information_errors_cross_the_shared_boundary() {
    let catalogue = validate_attribute_catalogue_json(b"").err();
    assert_eq!(
        catalogue.map(IdentityCoreErrorReason::from),
        Some(IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_EMPTY_INPUT),
    );
    let issuer = validate_issuer_information(&[]).err();
    assert_eq!(
        issuer.map(IdentityCoreErrorReason::from),
        Some(IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_EMPTY_ISSUER_INFORMATION),
    );
}

#[test]
fn annex_vi_binding_preserves_nested_catalogue_failure_and_assurance_reports_its_limit() {
    let catalogue = validate_attribute_catalogue_json(b"").err();
    assert_eq!(
        catalogue
            .map(CatalogueSchemaDialectError::Document)
            .map(AnnexViCatalogueBindingError::Dialect)
            .map(IdentityCoreErrorReason::from),
        Some(IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_EMPTY_INPUT),
    );
    assert_eq!(
        IdentityCoreErrorReason::from(WalletAssuranceError::EvidenceTooLarge),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED,
    );
}
