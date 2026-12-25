// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated did:web hosting and publication boundary.

use crate::document::{
    parse_and_validate_did_web_document,
    parse_and_validate_did_web_document_with_json_ld_processor, DidWebDocument,
    DidWebDocumentLimits, DidWebJsonLdProcessor,
};
use crate::error::{DidWebError, DidWebErrorReason, DidWebHostingError};
use crate::method::{did_web_document_url, parse_did_web};

include!("generated/provider_models_api.rs");

include!("generated/provider_api.rs");

include!("generated/provider_providers_api.rs");

include!("generated/provider_result_api.rs");

impl core::fmt::Debug for DidWebPublicationResult {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidWebPublicationResult(<redacted>)")
    }
}

include!("generated/provider_methods_api.rs");

fn create_did_web_document_impl(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    did: &str,
    document_json: &[u8],
    limits: DidWebDocumentLimits,
) -> Result<DidWebPublicationResult, DidWebError> {
    publish_document(
        provider,
        DidWebHostingOperation::Create,
        did,
        document_json,
        limits,
        None,
    )
}

fn create_did_web_document_with_json_ld_processor_impl(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    did: &str,
    document_json: &[u8],
    limits: DidWebDocumentLimits,
    processor: &dyn DidWebJsonLdProcessor,
) -> Result<DidWebPublicationResult, DidWebError> {
    publish_document(
        provider,
        DidWebHostingOperation::Create,
        did,
        document_json,
        limits,
        Some(processor),
    )
}

fn update_did_web_document_impl(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    did: &str,
    document_json: &[u8],
    limits: DidWebDocumentLimits,
) -> Result<DidWebPublicationResult, DidWebError> {
    publish_document(
        provider,
        DidWebHostingOperation::Update,
        did,
        document_json,
        limits,
        None,
    )
}

fn update_did_web_document_with_json_ld_processor_impl(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    did: &str,
    document_json: &[u8],
    limits: DidWebDocumentLimits,
    processor: &dyn DidWebJsonLdProcessor,
) -> Result<DidWebPublicationResult, DidWebError> {
    publish_document(
        provider,
        DidWebHostingOperation::Update,
        did,
        document_json,
        limits,
        Some(processor),
    )
}

fn deactivate_did_web_document_impl(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    did: &str,
) -> Result<DidWebHostingReceipt, DidWebError> {
    let identifier = parse_did_web(did)?;
    let resolution_url = did_web_document_url(identifier.as_str())?;
    let provider = authenticated_provider(provider, DidWebHostingOperation::Deactivate)?;
    let receipt = provider.execute(DidWebPublicationRequest {
        operation: DidWebHostingOperation::Deactivate,
        did: identifier.as_str(),
        resolution_url: &resolution_url,
        document: None,
    })?;
    validate_receipt(receipt, DidWebHostingOperation::Deactivate)
}

fn publish_document(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    operation: DidWebHostingOperation,
    did: &str,
    document_json: &[u8],
    limits: DidWebDocumentLimits,
    processor: Option<&dyn DidWebJsonLdProcessor>,
) -> Result<DidWebPublicationResult, DidWebError> {
    let identifier = parse_did_web(did)?;
    let document = match processor {
        Some(processor) => parse_and_validate_did_web_document_with_json_ld_processor(
            &identifier,
            document_json,
            limits,
            processor,
        )?,
        None => parse_and_validate_did_web_document(&identifier, document_json, limits)?,
    };
    let resolution_url = did_web_document_url(identifier.as_str())?;
    let provider = authenticated_provider(provider, operation)?;
    let receipt = provider.execute(DidWebPublicationRequest {
        operation,
        did: identifier.as_str(),
        resolution_url: &resolution_url,
        document: Some(&document),
    })?;
    let receipt = validate_receipt(receipt, operation)?;
    Ok(DidWebPublicationResult { document, receipt })
}

fn authenticated_provider(
    provider: Option<&dyn AuthenticatedDidWebHostingProvider>,
    operation: DidWebHostingOperation,
) -> Result<&dyn AuthenticatedDidWebHostingProvider, DidWebError> {
    let provider = provider.ok_or(DidWebError::new(DidWebErrorReason::ProviderUnavailable))?;
    if !provider.is_authenticated_for(operation) {
        return Err(DidWebError::new(DidWebErrorReason::ProviderUnauthenticated));
    }
    Ok(provider)
}

fn validate_receipt(
    receipt: DidWebHostingReceipt,
    expected: DidWebHostingOperation,
) -> Result<DidWebHostingReceipt, DidWebError> {
    if receipt.operation != expected {
        return Err(DidWebError::new(DidWebErrorReason::ProviderFailure));
    }
    Ok(receipt)
}
