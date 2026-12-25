// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_method_ebsi::{
    validate_did_ebsi_resolution, write_did_ebsi_registry_document,
    AuthenticatedDidEbsiRegistryProvider, DidEbsiDocumentLimits, DidEbsiRegistryOperation,
    DidEbsiRegistryProviderError, DidEbsiRegistryProviderErrorReason, DidEbsiRegistryWriteRequest,
    DidEbsiRegistryWriteResponse, DidEbsiRegistryWriteResult, DidEbsiResolution,
    DidEbsiResolutionAssurance, DidEbsiResolveRequest,
};
use reallyme_did_method_web::{
    parse_did_web, DidWebDocument, DidWebErrorReason, DidWebMediaType,
};
use reallyme_did_types::DIDDocument;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::commands::{
    DidCreateRequest, DidDeactivateRequest, DidDesignateMessagingPreKeysRequest,
    DidReplaceCompromisedKeysRequest, DidRotateAllDocumentKeysRequest,
    DidRotateMessagingPreKeysRequest, DidRotateRelationshipKeysDocumentRequest,
    DidRotateSelectedKeysRequest, DidSetKeyRelationshipsDocumentRequest, DidUpdateRequest,
};
use crate::error::DidApiError;
use crate::parse::parse_did_url;
use crate::validate::{
    validate_did_with_history, validate_did_with_successors_from_trusted_head,
    DidValidationIssue, DomainVerificationEnv,
};

include!("generated/section_01_symbols_api.rs");

const DID_JSON_CONTENT_TYPE: &str = "application/did+json";
/// DID method validated by the generic provider resolution path.
const GENERIC_RESOLUTION_METHOD: &str = "me";
const DID_LD_JSON_CONTENT_TYPE: &str = "application/did+ld+json";

include!("generated/section_01_api.rs");
impl core::fmt::Debug for DidResolveRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidResolveRequest(<redacted>)")
    }
}
impl Zeroize for DidResolveRequest {
    fn zeroize(&mut self) {
        self.did.zeroize();
        self.version_id.zeroize();
        self.version_time.zeroize();
        self.minimum_version_sequence = None;
        self.trusted_head.zeroize();
    }
}
impl Drop for DidResolveRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidResolveRequest {}

impl core::fmt::Debug for DidResolutionTrustedHead {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidResolutionTrustedHead(<redacted>)")
    }
}

include!("generated/section_01_models_api.rs");

include!("generated/section_01_result_api.rs");

impl core::fmt::Debug for DidWebProviderResolution {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidWebProviderResolution(<redacted>)")
    }
}

include!("generated/section_01_methods_api.rs");

impl SensitiveDidResolutionResult {
    fn from_result(inner: DidResolutionResult) -> Self {
        Self { inner }
    }

    fn as_result_impl(&self) -> &DidResolutionResult {
        &self.inner
    }
}

impl core::fmt::Debug for SensitiveDidResolutionResult {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SensitiveDidResolutionResult(<redacted>)")
    }
}

impl Zeroize for SensitiveDidResolutionResult {
    fn zeroize(&mut self) {
        if let Some(document) = &mut self.inner.document {
            document.zeroize();
        }
        self.inner.document = None;
        for document in &mut self.inner.history {
            document.zeroize();
        }
        self.inner.history.clear();
        self.inner.resolution_metadata.content_type.zeroize();
        self.inner.resolution_metadata.retrieved_at.zeroize();
        self.inner.resolution_metadata.resolver.zeroize();
        self.inner.resolution_metadata.sequence = None;
        if let Some(metadata) = &mut self.inner.document_metadata {
            metadata.created.zeroize();
            metadata.updated.zeroize();
            metadata.deactivated = false;
            metadata.version_id.zeroize();
            metadata.next_version_id.zeroize();
            metadata.valid_from.zeroize();
            metadata.valid_until.zeroize();
        }
        self.inner.document_metadata = None;
        self.inner.validation_warnings.clear();
    }
}

impl Drop for SensitiveDidResolutionResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveDidResolutionResult {}

include!("generated/section_01_providers_api.rs");
