// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_crypto::{
    ed25519::verify_ed25519, operations::constant_time::equal, sha2::digest as sha256,
};
use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    AuthorizeQualifiedSignature, CreateQualifiedSignature, QualifiedSignatureCompletionProfile,
    QualifiedSignatureCompletionReceipt, QualifiedSignatureOperationResult,
    QualifiedSignatureProviderCompletion, QualifiedSignatureRecord, QualifiedSignatureState,
    RequestQualifiedSignature, ValidateQualifiedJadesSignature,
};

use super::{
    operation_id, status, Error, QualifiedSignatureStoreError, QualifiedSignatureWorkflow,
    QualifiedSigningProviderError, Result, ED25519_SIGNATURE_BYTES,
};
use zeroize::Zeroizing;

use crate::qualified_signature::{validate_qualified_jades_signature, QualifiedJadesTrust};

const MAX_ATTACHED_DOCUMENT_BYTES: usize = 512 * 1024;

/// Outcome of the configured signing device's request or reconciliation.
pub enum QualifiedSigningProviderResult {
    /// The exact operation has yet to produce an artifact.
    Pending,
    /// Signed artifact with its qualified evidence and provider-bound receipt.
    Signed(Box<QualifiedSignatureProviderCompletion>),
}

/// Independently configured qualified signing device or service adapter.
///
/// The provider must bind its activation to the exact document and
/// credential, enforce the signed expiry for new operations, and treat the
/// principal and operation identifier as one durable idempotency key.
pub trait QualifiedSigningProvider {
    /// Start or resume the exact idempotent operation.
    fn submit(
        &self,
        request: &RequestQualifiedSignature,
        activation: &AuthorizeQualifiedSignature,
        document: &[u8],
    ) -> core::result::Result<QualifiedSigningProviderResult, QualifiedSigningProviderError>;

    /// Reconcile a known operation without creating a new signing action.
    fn reconcile(
        &self,
        request: &RequestQualifiedSignature,
        activation: &AuthorizeQualifiedSignature,
    ) -> core::result::Result<QualifiedSigningProviderResult, QualifiedSigningProviderError>;
}

impl QualifiedSignatureWorkflow<'_> {
    /// Consume the recorded activation and independently validate the output.
    ///
    /// The signing state is persisted before any provider call. If a reply
    /// is lost, the exact operation can be reconciled by its immutable ID.
    pub fn create(
        &self,
        command: &CreateQualifiedSignature,
        provider: &dyn QualifiedSigningProvider,
        trust: &QualifiedJadesTrust<'_>,
    ) -> Result<QualifiedSignatureOperationResult> {
        use QualifiedSignatureState as State;

        if command.document.len() > MAX_ATTACHED_DOCUMENT_BYTES {
            return Err(Error::Input);
        }
        let id = operation_id(command.operation_id.as_slice())?;
        let snapshot = self.load(id)?.ok_or(Error::NotFound)?;
        if snapshot.revision != command.expected_revision {
            return Err(Error::Conflict);
        }
        let request = snapshot
            .request
            .as_option()
            .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
        if request.kind != trust.policy.kind
            || !equal(
                sha256(command.document.as_slice()).as_bytes(),
                request.document_sha256.as_slice(),
            )
        {
            return Err(Error::Authorization);
        }
        let now = trust.observed_at.unix_timestamp();
        let active = match snapshot.state.as_known() {
            Some(State::Completed) => return operation_result(&snapshot, now),
            Some(State::Signing) => snapshot,
            Some(State::Authorized) => {
                require_activation(&snapshot, now)?;
                self.commit(
                    command.expected_revision,
                    snapshot.with_state(State::Signing),
                )?
            }
            _ => return Err(Error::Conflict),
        };

        let request = active
            .request
            .as_option()
            .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
        let authorization = active
            .activation
            .as_option()
            .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
        let response = match require_activation(&active, now) {
            Ok(()) => provider.submit(request, authorization, command.document.as_slice())?,
            Err(Error::Expired) => provider.reconcile(request, authorization)?,
            Err(error) => return Err(error),
        };
        let QualifiedSigningProviderResult::Signed(completion) = response else {
            return operation_result(&active, now);
        };

        let artifact = completion
            .artifact
            .as_option()
            .ok_or(Error::ProviderBinding)?;
        let receipt = completion
            .receipt
            .as_option()
            .ok_or(Error::ProviderBinding)?;
        self.verify_completion(request, authorization, artifact, receipt)?;

        // Check the exact certificate, content and independently approved
        // profile before installing a completed result or exposing its bytes.
        if !equal(
            artifact.expected_document_sha256.as_slice(),
            request.document_sha256.as_slice(),
        ) || !equal(
            sha256(artifact.signer_certificate_der.as_slice()).as_bytes(),
            request.signer_certificate_sha256.as_slice(),
        ) {
            return Err(Error::ProviderBinding);
        }
        let verified = validate_qualified_jades_signature(artifact, trust)?;
        let completed = self.commit(
            active.revision,
            active
                .with_completed_signature(artifact.clone())
                .with_completion_receipt(receipt.clone())
                .with_validation_result(verified)
                .with_state(State::Completed),
        )?;
        operation_result(&completed, now)
    }
    fn verify_completion(
        &self,
        request: &RequestQualifiedSignature,
        authorization: &AuthorizeQualifiedSignature,
        artifact: &ValidateQualifiedJadesSignature,
        receipt: &QualifiedSignatureCompletionReceipt,
    ) -> Result<()> {
        let claims = receipt.claims.as_option().ok_or(Error::ProviderBinding)?;
        if claims.profile.as_known()
            != Some(QualifiedSignatureCompletionProfile::ReallymeSigningCompletionV1)
            || !equal(
                claims.operation_id.as_slice(),
                request.operation_id.as_slice(),
            )
            || !equal(claims.principal_sha256.as_slice(), self.principal.as_ref())
            || !equal(
                claims.activation_signature_sha256.as_slice(),
                sha256(authorization.approval_signature.as_slice()).as_bytes(),
            )
            || receipt.receipt_signature.len() != ED25519_SIGNATURE_BYTES
        {
            return Err(Error::ProviderBinding);
        }
        // Bind the exact compact signature bytes to this approval before
        // performing the separate JAdES and evidence validation.
        if artifact.compact_jades.len() > reallyme_trust_jades::MAX_JADES_COMPACT_BYTES
            || !equal(
                claims.artifact_sha256.as_slice(),
                sha256(artifact.compact_jades.as_slice()).as_bytes(),
            )
        {
            return Err(Error::ProviderBinding);
        }
        let input = Zeroizing::new(claims.encode_to_vec());
        verify_ed25519(
            &*self.completion_key,
            input.as_slice(),
            receipt.receipt_signature.as_slice(),
        )
        .map_err(|_| Error::ProviderBinding)
    }
}

fn require_activation(snapshot: &QualifiedSignatureRecord, now: i64) -> Result<()> {
    let authorization = snapshot
        .activation
        .as_option()
        .and_then(|authorization| authorization.claims.as_option())
        .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
    if authorization.expires_at <= now {
        return Err(Error::Expired);
    }
    Ok(())
}

fn operation_result(
    record: &QualifiedSignatureRecord,
    observed_at: i64,
) -> Result<QualifiedSignatureOperationResult> {
    let mut result =
        QualifiedSignatureOperationResult::default().with_status(status(record, observed_at)?);
    if record.state.as_known() == Some(QualifiedSignatureState::Completed) {
        let artifact = record
            .completed_signature
            .as_option()
            .ok_or(QualifiedSignatureStoreError::InvalidRecord)?;
        result = result.with_compact_jades(artifact.compact_jades.clone());
    }
    Ok(result)
}
