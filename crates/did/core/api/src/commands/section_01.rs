// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::{alg_str_to_alg, Algorithm};
use reallyme_did_types::{DIDDocument, DomainVerification, Service};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::DidApiError;
use crate::messaging::services_with_designated_pre_keys;
use crate::profile::DidProfile;
use crate::resolve::{DidProvider, DidResolutionResult, DidResolveRequest};
use crate::rotate::RekeyRelationship;
use crate::validate::{
    validate_did, validate_did_consistency, validate_did_transition, DomainVerificationEnv,
};
use reallyme_did_core::update::merge::merge_domain_verification;
use reallyme_did_core::validate::{
    validate_all_domain_bindings, validate_did_me_structure, validate_services,
};

include!("generated/section_01_symbols_api.rs");

include!("generated/section_01_models_api.rs");

include!("generated/section_01_api.rs");

include!("generated/section_01_methods_api.rs");

impl SensitiveDidCreatedDocument {
    fn from_document(inner: DIDDocument) -> Self {
        Self { inner }
    }

    fn as_document_impl(&self) -> &DIDDocument {
        &self.inner
    }
}

impl core::fmt::Debug for SensitiveDidCreatedDocument {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SensitiveDidCreatedDocument(<redacted>)")
    }
}

impl Zeroize for SensitiveDidCreatedDocument {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SensitiveDidCreatedDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveDidCreatedDocument {}

impl DidCreateRequest {
    fn did_me_impl() -> Self {
        Self {
            method: DidMethod::DidMe,
            profile: None,
        }
    }
}

impl Zeroize for DidStringPropertyUpdate {
    fn zeroize(&mut self) {
        if let Self::Set(value) = self {
            value.zeroize();
        }
    }
}

impl core::fmt::Debug for DidUpdateRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidUpdateRequest(<redacted>)")
    }
}

impl Zeroize for DidUpdateRequest {
    fn zeroize(&mut self) {
        self.document.zeroize();
        if let Some(services) = &mut self.services {
            for service in services.iter_mut() {
                service.zeroize();
            }
            services.clear();
        }
        self.services = None;
        if let Some(identifiers) = &mut self.also_known_as {
            for identifier in identifiers.iter_mut() {
                identifier.zeroize();
            }
            identifiers.clear();
        }
        self.also_known_as = None;
        self.hardware_bound = None;
        self.biometric_protected = None;
        self.user_verification_method.zeroize();
        self.device_model.zeroize();
        if let Some(verifications) = &mut self.domain_verification {
            for verification in verifications.iter_mut() {
                verification.zeroize();
            }
            verifications.clear();
        }
        self.domain_verification = None;
    }
}

impl Drop for DidUpdateRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidUpdateRequest {}

impl SensitiveDidUpdatedDocument {
    fn from_document(inner: DIDDocument) -> Self {
        Self { inner }
    }

    fn as_document_impl(&self) -> &DIDDocument {
        &self.inner
    }
}

impl core::fmt::Debug for SensitiveDidUpdatedDocument {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SensitiveDidUpdatedDocument(<redacted>)")
    }
}

impl Zeroize for SensitiveDidUpdatedDocument {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SensitiveDidUpdatedDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveDidUpdatedDocument {}

impl core::fmt::Debug for DidDeactivateRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidDeactivateRequest(<redacted>)")
    }
}

impl Zeroize for DidDeactivateRequest {
    fn zeroize(&mut self) {
        self.document.zeroize();
    }
}

impl Drop for DidDeactivateRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidDeactivateRequest {}

impl SensitiveDidDeactivatedDocument {
    fn from_document(inner: DIDDocument) -> Self {
        Self { inner }
    }

    fn as_document_impl(&self) -> &DIDDocument {
        &self.inner
    }
}

impl core::fmt::Debug for SensitiveDidDeactivatedDocument {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SensitiveDidDeactivatedDocument(<redacted>)")
    }
}

impl Zeroize for SensitiveDidDeactivatedDocument {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SensitiveDidDeactivatedDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveDidDeactivatedDocument {}

impl core::fmt::Debug for DidRotateSelectedKeysRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidRotateSelectedKeysRequest(<redacted>)")
    }
}

impl Zeroize for DidRotateSelectedKeysRequest {
    fn zeroize(&mut self) {
        self.document.zeroize();
        for identifier in &mut self.verification_method_ids {
            identifier.zeroize();
        }
        self.verification_method_ids.clear();
        self.created.zeroize();
    }
}

impl Drop for DidRotateSelectedKeysRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidRotateSelectedKeysRequest {}

impl core::fmt::Debug for DidReplaceCompromisedKeysRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidReplaceCompromisedKeysRequest(<redacted>)")
    }
}

impl Zeroize for DidReplaceCompromisedKeysRequest {
    fn zeroize(&mut self) {
        self.document.zeroize();
        for identifier in &mut self.compromised_verification_method_ids {
            identifier.zeroize();
        }
        self.compromised_verification_method_ids.clear();
        self.created.zeroize();
    }
}

impl Drop for DidReplaceCompromisedKeysRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DidReplaceCompromisedKeysRequest {}

impl SensitiveDidRotatedDocument {
    fn from_document(inner: DIDDocument) -> Self {
        Self { inner }
    }

    fn as_document_impl(&self) -> &DIDDocument {
        &self.inner
    }
}

impl core::fmt::Debug for SensitiveDidRotatedDocument {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SensitiveDidRotatedDocument(<redacted>)")
    }
}

impl Zeroize for SensitiveDidRotatedDocument {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SensitiveDidRotatedDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveDidRotatedDocument {}
