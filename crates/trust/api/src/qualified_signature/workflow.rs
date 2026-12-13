// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Durable request, authorization and completion for qualified signing.

use buffa::Message;
use reallyme_crypto::{ed25519::verify_ed25519, operations::constant_time::equal};
use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    AuthorizeQualifiedSignature, ElectronicSignatureKind, GetQualifiedSignatureStatus,
    QualifiedSignatureActivationProfile, QualifiedSignatureRecord, QualifiedSignatureState,
    QualifiedSignatureStatus, RequestQualifiedSignature, SignatureLevel,
};
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::QualifiedJadesValidationError;

#[path = "workflow/create_signature.rs"]
mod create_signature;
#[path = "workflow/extend_validation_data.rs"]
mod extend_validation_data;

pub use create_signature::{QualifiedSigningProvider, QualifiedSigningProviderResult};
pub use extend_validation_data::{extend_validation_data, SignatureValidationExtensionError};

const SHA256_BYTES: usize = 32;
const OPERATION_ID_BYTES: usize = 32;
const MAX_APPROVAL_WINDOW_SECONDS: i64 = 900;
const ED25519_SIGNATURE_BYTES: usize = 64;

/// Privacy-safe failure from the durable signing store.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum QualifiedSignatureStoreError {
    /// The requested transaction could not be completed.
    #[error("qualified signature store unavailable")]
    Unavailable,
    /// The persisted record failed the storage contract.
    #[error("invalid stored qualified signature operation")]
    InvalidRecord,
}

/// Privacy-safe outcome when the configured signing device cannot resolve an operation.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum QualifiedSigningProviderError {
    /// The provider's outcome is unknown and must be reconciled by operation ID.
    #[error("qualified signing provider outcome unavailable")]
    Unavailable,
    /// The provider rejected the independently authorized operation.
    #[error("qualified signing operation rejected")]
    Rejected,
}

/// Stable failure for a qualified signature workflow transition.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QualifiedSignatureWorkflowError {
    /// The requested profile, principal, document or operation ID is invalid.
    #[error("invalid qualified signature workflow input")]
    Input,
    /// No matching operation exists for the authenticated principal.
    #[error("qualified signature operation absent")]
    NotFound,
    /// The requested transition conflicts with the current revision or state.
    #[error("qualified signature operation revision conflict")]
    Conflict,
    /// The request or its authorization expired before signing began.
    #[error("qualified signature authorization expired")]
    Expired,
    /// The verified approval does not bind this exact operation, document and key.
    #[error("qualified signature activation mismatch")]
    Authorization,
    /// The completed signature does not match the approved operation.
    #[error("qualified signing result mismatch")]
    ProviderBinding,
    /// The signature failed independent qualified validation.
    #[error(transparent)]
    Validation(#[from] QualifiedJadesValidationError),
    /// The configured signing provider did not complete the request.
    #[error(transparent)]
    Provider(#[from] QualifiedSigningProviderError),
    /// The durable operation could not be read or committed.
    #[error(transparent)]
    Store(#[from] QualifiedSignatureStoreError),
}

type Error = QualifiedSignatureWorkflowError;
type Result<T> = core::result::Result<T, Error>;

/// Atomic storage bound to authenticated principal and operation ID.
///
/// Implementations must treat a zero revision as absent, encrypt retained
/// signed documents and activation evidence, and make version comparisons
/// atomic across every service replica.
pub trait QualifiedSignatureStore {
    /// Read the exact current record scoped to the authenticated principal.
    fn load(
        &self,
        principal: &[u8; SHA256_BYTES],
        operation: &[u8; OPERATION_ID_BYTES],
    ) -> core::result::Result<Option<QualifiedSignatureRecord>, QualifiedSignatureStoreError>;

    /// Install the new state only if its immutable request key and revision agree.
    fn compare_and_swap(
        &self,
        expected_revision: u64,
        record: QualifiedSignatureRecord,
    ) -> core::result::Result<bool, QualifiedSignatureStoreError>;
}

/// Qualified signing session scoped to a principal authenticated by the host.
pub struct QualifiedSignatureWorkflow<'a> {
    principal: Zeroizing<[u8; SHA256_BYTES]>,
    approval_key: Zeroizing<[u8; SHA256_BYTES]>,
    completion_key: Zeroizing<[u8; SHA256_BYTES]>,
    store: &'a dyn QualifiedSignatureStore,
}

impl<'a> QualifiedSignatureWorkflow<'a> {
    /// Bind the authenticated principal and independently pinned authority keys.
    ///
    /// The approval authority authorizes the operation, and the provider
    /// completion authority attests which artifact the device produced.
    #[must_use]
    pub fn new(
        authenticated_principal_sha256: [u8; SHA256_BYTES],
        registered_approval_ed25519_key: [u8; SHA256_BYTES],
        provider_completion_ed25519_key: [u8; SHA256_BYTES],
        store: &'a dyn QualifiedSignatureStore,
    ) -> Self {
        Self {
            principal: Zeroizing::new(authenticated_principal_sha256),
            approval_key: Zeroizing::new(registered_approval_ed25519_key),
            completion_key: Zeroizing::new(provider_completion_ed25519_key),
            store,
        }
    }

    /// Create or read an idempotent request for the same operation and document.
    pub fn request(
        &self,
        request: &RequestQualifiedSignature,
        now: OffsetDateTime,
    ) -> Result<QualifiedSignatureStatus> {
        let id = operation_id(request.operation_id.as_slice())?;
        let now_unix = now.unix_timestamp();
        let bound = now_unix
            .checked_add(MAX_APPROVAL_WINDOW_SECONDS)
            .ok_or(Error::Input)?;
        if !matches!(
            request.kind.as_known(),
            Some(ElectronicSignatureKind::Signature | ElectronicSignatureKind::Seal)
        ) || request.requested_level.as_known() != Some(SignatureLevel::Qualified)
            || request.document_sha256.len() != SHA256_BYTES
            || request.signer_certificate_sha256.len() != SHA256_BYTES
            || request.expires_at > bound
        {
            return Err(Error::Input);
        }
        if let Some(existing) = self.load(id)? {
            if existing.request.as_option() != Some(request) {
                return Err(Error::Conflict);
            }
            return status(&existing, now_unix);
        }
        if request.expires_at <= now_unix {
            return Err(Error::Expired);
        }
        let record = QualifiedSignatureRecord::default()
            .with_principal_sha256(self.principal.as_ref().to_vec())
            .with_request(request.clone())
            .with_state(QualifiedSignatureState::Requested);
        let created = self.commit(0, record)?;
        status(&created, now_unix)
    }

    /// Verify and record a separately signed activation for the exact request.
    pub fn authorize(
        &self,
        authorization: &AuthorizeQualifiedSignature,
        now: OffsetDateTime,
    ) -> Result<QualifiedSignatureStatus> {
        let claims = authorization
            .claims
            .as_option()
            .ok_or(Error::Authorization)?;
        let id = operation_id(claims.operation_id.as_slice())?;
        let record = self.load(id)?.ok_or(Error::NotFound)?;
        let request = record.request.as_option().ok_or(Error::Input)?;
        if record.revision != authorization.expected_revision
            || record.state.as_known() != Some(QualifiedSignatureState::Requested)
        {
            return Err(Error::Conflict);
        }
        if claims.expires_at <= now.unix_timestamp() || request.expires_at <= now.unix_timestamp() {
            return Err(Error::Expired);
        }
        if claims.profile.as_known()
            != Some(QualifiedSignatureActivationProfile::ReallymeSigningApprovalV1)
            || !equal(claims.principal_sha256.as_slice(), self.principal.as_ref())
            || claims.kind != request.kind
            || !equal(
                claims.document_sha256.as_slice(),
                request.document_sha256.as_slice(),
            )
            || !equal(
                claims.signer_certificate_sha256.as_slice(),
                request.signer_certificate_sha256.as_slice(),
            )
            || claims.expires_at > request.expires_at
            || authorization.approval_signature.len() != ED25519_SIGNATURE_BYTES
        {
            return Err(Error::Authorization);
        }
        let approval_input = Zeroizing::new(claims.encode_to_vec());
        verify_ed25519(
            &*self.approval_key,
            approval_input.as_slice(),
            authorization.approval_signature.as_slice(),
        )
        .map_err(|_| Error::Authorization)?;
        let activated = self.commit(
            authorization.expected_revision,
            record
                .with_activation(authorization.clone())
                .with_state(QualifiedSignatureState::Authorized),
        )?;
        status(&activated, now.unix_timestamp())
    }

    /// Read only a status projection for the authenticated principal.
    pub fn get_status(
        &self,
        query: &GetQualifiedSignatureStatus,
        now: OffsetDateTime,
    ) -> Result<QualifiedSignatureStatus> {
        let id = operation_id(query.operation_id.as_slice())?;
        let record = self.load(id)?.ok_or(Error::NotFound)?;
        status(&record, now.unix_timestamp())
    }

    fn load(&self, id: &[u8; OPERATION_ID_BYTES]) -> Result<Option<QualifiedSignatureRecord>> {
        let record = self.store.load(&self.principal, id)?;
        if let Some(value) = &record {
            let request = value
                .request
                .as_option()
                .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
            if value.revision == 0
                || !equal(value.principal_sha256.as_slice(), self.principal.as_ref())
                || !equal(request.operation_id.as_slice(), id)
            {
                return Err(QualifiedSignatureStoreError::InvalidRecord.into());
            }
        }
        Ok(record)
    }

    fn commit(
        &self,
        expected: u64,
        mut record: QualifiedSignatureRecord,
    ) -> Result<QualifiedSignatureRecord> {
        record.revision = expected.checked_add(1).ok_or(Error::Conflict)?;
        if !self.store.compare_and_swap(expected, record.clone())? {
            return Err(Error::Conflict);
        }
        Ok(record)
    }
}

fn operation_id(id: &[u8]) -> Result<&[u8; OPERATION_ID_BYTES]> {
    let fixed = <&[u8; OPERATION_ID_BYTES]>::try_from(id).map_err(|_| Error::Input)?;
    if fixed.iter().all(|octet| *octet == 0) {
        return Err(Error::Input);
    }
    Ok(fixed)
}

fn status(record: &QualifiedSignatureRecord, now: i64) -> Result<QualifiedSignatureStatus> {
    use QualifiedSignatureState as State;

    let expires = record
        .request
        .as_option()
        .ok_or(QualifiedSignatureStoreError::InvalidRecord)?
        .expires_at;
    let stored = record
        .state
        .as_known()
        .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
    let effective = match stored {
        State::Requested if expires <= now => State::Expired,
        State::Authorized
            if record
                .activation
                .as_option()
                .and_then(|authorization| authorization.claims.as_option())
                .ok_or(QualifiedSignatureStoreError::InvalidRecord)?
                .expires_at
                <= now =>
        {
            State::Expired
        }
        State::Requested | State::Authorized | State::Signing | State::Completed => stored,
        _ => return Err(QualifiedSignatureStoreError::InvalidRecord.into()),
    };
    let mut result = QualifiedSignatureStatus::default()
        .with_revision(record.revision)
        .with_state(effective)
        .with_achieved_level(SignatureLevel::Indeterminate);
    if effective == State::Completed {
        let validation = record
            .validation_result
            .as_option()
            .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
        result = result
            .with_achieved_level(SignatureLevel::Qualified)
            .with_validation_result(validation.clone());
    }
    Ok(result)
}
