// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cell::{Cell, RefCell};

use buffa::Message;
use reallyme_crypto::ed25519::{generate_ed25519_keypair_from_seed, sign_ed25519};
use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    AuthorizeQualifiedSignature, CreateQualifiedSignature, ElectronicSignatureKind,
    GetQualifiedSignatureStatus, QualifiedSignatureActivationClaims,
    QualifiedSignatureActivationProfile, QualifiedSignatureCompletionClaims,
    QualifiedSignatureCompletionProfile, QualifiedSignatureCompletionReceipt,
    QualifiedSignatureOperationResult, QualifiedSignatureProviderCompletion,
    QualifiedSignatureRecord, QualifiedSignatureState, QualifiedSignatureStatus,
    RequestQualifiedSignature, SignatureLevel, ValidateQualifiedJadesSignature,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::qualified_signature::workflow::{
    QualifiedSignatureStore, QualifiedSignatureStoreError, QualifiedSignatureWorkflow,
    QualifiedSignatureWorkflowError as Error, QualifiedSigningProvider,
    QualifiedSigningProviderError, QualifiedSigningProviderResult,
};

use super::{fixture, sha256, JADES, PROOF_AT, SIGNER};

const PRINCIPAL: [u8; 32] = [0x2A; 32];
const OPERATION: [u8; 32] = [0x59; 32];
const DOCUMENT: &[u8] = b"Attached synthetic signer document";

#[derive(Default)]
struct FixtureStore(RefCell<Option<QualifiedSignatureRecord>>);

impl QualifiedSignatureStore for FixtureStore {
    fn load(
        &self,
        principal: &[u8; 32],
        operation: &[u8; 32],
    ) -> Result<Option<QualifiedSignatureRecord>, QualifiedSignatureStoreError> {
        Ok(self
            .0
            .borrow()
            .as_ref()
            .filter(|record| {
                record.principal_sha256.as_slice() == principal
                    && record
                        .request
                        .as_option()
                        .is_some_and(|request| request.operation_id.as_slice() == operation)
            })
            .cloned())
    }

    fn compare_and_swap(
        &self,
        expected_revision: u64,
        record: QualifiedSignatureRecord,
    ) -> Result<bool, QualifiedSignatureStoreError> {
        let mut entry = self.0.borrow_mut();
        if entry.as_ref().map_or(0, |current| current.revision) != expected_revision {
            return Ok(false);
        }
        *entry = Some(record);
        Ok(true)
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(PROOF_AT)
        .unwrap()
        .checked_add(Duration::seconds(2))
        .unwrap()
}

fn signature_request() -> RequestQualifiedSignature {
    RequestQualifiedSignature::default()
        .with_operation_id(OPERATION.to_vec())
        .with_kind(ElectronicSignatureKind::Signature)
        .with_requested_level(SignatureLevel::Qualified)
        .with_document_sha256(sha256(DOCUMENT).as_bytes().to_vec())
        .with_signer_certificate_sha256(sha256(SIGNER).as_bytes().to_vec())
        .with_expires_at(now().unix_timestamp().checked_add(60).unwrap())
}

fn approval_keypair() -> ([u8; 32], Zeroizing<Vec<u8>>) {
    let (public, secret) = generate_ed25519_keypair_from_seed(&[0x37; 32]).unwrap();
    (public.try_into().unwrap(), secret)
}

fn activation_claims(request: &RequestQualifiedSignature) -> QualifiedSignatureActivationClaims {
    QualifiedSignatureActivationClaims::default()
        .with_profile(QualifiedSignatureActivationProfile::ReallymeSigningApprovalV1)
        .with_operation_id(request.operation_id.clone())
        .with_principal_sha256(PRINCIPAL.to_vec())
        .with_kind(ElectronicSignatureKind::Signature)
        .with_document_sha256(request.document_sha256.clone())
        .with_signer_certificate_sha256(request.signer_certificate_sha256.clone())
        .with_expires_at(request.expires_at)
}

fn sign_approval(
    claims: QualifiedSignatureActivationClaims,
    secret: &[u8],
) -> AuthorizeQualifiedSignature {
    let wire = Zeroizing::new(claims.encode_to_vec());
    let signature = sign_ed25519(secret, wire.as_slice()).unwrap();
    AuthorizeQualifiedSignature::default()
        .with_claims(claims)
        .with_approval_signature(signature)
        .with_expected_revision(1)
}

#[test]
fn signature_request_keeps_an_idempotent_revision_through_generated_round_trip() {
    let store = FixtureStore::default();
    let (key, _) = approval_keypair();
    let workflow = QualifiedSignatureWorkflow::new(PRINCIPAL, key, key, &store);
    let input = Zeroizing::new(signature_request().encode_to_vec());
    let request = RequestQualifiedSignature::decode(&mut input.as_slice()).unwrap();
    let first = workflow.request(&request, now()).unwrap();
    let again = workflow.request(&request, now()).unwrap();
    assert_eq!(first, again);
    assert_eq!(
        first.state.as_known(),
        Some(QualifiedSignatureState::Requested)
    );
    assert_eq!(first.revision, 1);
    let conflicting = request.with_document_sha256(vec![0; 32]);
    assert!(matches!(
        workflow.request(&conflicting, now()),
        Err(Error::Conflict)
    ));
}

#[test]
fn signature_authorization_binds_the_signed_principal_document_and_key() {
    let store = FixtureStore::default();
    let (key, secret) = approval_keypair();
    let workflow = QualifiedSignatureWorkflow::new(PRINCIPAL, key, key, &store);
    let request = signature_request();
    workflow.request(&request, now()).unwrap();

    let wrong_principal = sign_approval(
        activation_claims(&request).with_principal_sha256(vec![1; 32]),
        &secret,
    );
    assert!(matches!(
        workflow.authorize(&wrong_principal, now()),
        Err(Error::Authorization)
    ));
    let wrong_document = sign_approval(
        activation_claims(&request).with_document_sha256(vec![2; 32]),
        &secret,
    );
    assert!(matches!(
        workflow.authorize(&wrong_document, now()),
        Err(Error::Authorization)
    ));
    let wrong_key = sign_approval(
        activation_claims(&request).with_signer_certificate_sha256(vec![3; 32]),
        &secret,
    );
    assert!(matches!(
        workflow.authorize(&wrong_key, now()),
        Err(Error::Authorization)
    ));

    let valid = sign_approval(activation_claims(&request), &secret);
    let invalid_signature = valid.clone().with_approval_signature(vec![0; 64]);
    assert!(matches!(
        workflow.authorize(&invalid_signature, now()),
        Err(Error::Authorization)
    ));
    let wire = Zeroizing::new(valid.encode_to_vec());
    let decoded = AuthorizeQualifiedSignature::decode(&mut wire.as_slice()).unwrap();
    let authorized = workflow.authorize(&decoded, now()).unwrap();
    assert_eq!(
        authorized.state.as_known(),
        Some(QualifiedSignatureState::Authorized)
    );
    assert_eq!(authorized.revision, 2);
    assert!(matches!(
        workflow.authorize(&decoded, now()),
        Err(Error::Conflict)
    ));
}

struct LostReplyProvider {
    artifact: ValidateQualifiedJadesSignature,
    calls: RefCell<Vec<&'static str>>,
    completion_secret: Zeroizing<Vec<u8>>,
    wrong_operation: Cell<bool>,
}

impl QualifiedSigningProvider for LostReplyProvider {
    fn submit(
        &self,
        _: &RequestQualifiedSignature,
        _: &AuthorizeQualifiedSignature,
        document: &[u8],
    ) -> Result<QualifiedSigningProviderResult, QualifiedSigningProviderError> {
        assert_eq!(document, DOCUMENT);
        self.calls.borrow_mut().push("submit");
        Err(QualifiedSigningProviderError::Unavailable)
    }

    fn reconcile(
        &self,
        request: &RequestQualifiedSignature,
        activation: &AuthorizeQualifiedSignature,
    ) -> Result<QualifiedSigningProviderResult, QualifiedSigningProviderError> {
        self.calls.borrow_mut().push("reconcile");
        let operation_id = if self.wrong_operation.get() {
            vec![0xFF; 32].into()
        } else {
            request.operation_id.clone()
        };
        let payload = QualifiedSignatureCompletionClaims::default()
            .with_profile(QualifiedSignatureCompletionProfile::ReallymeSigningCompletionV1)
            .with_operation_id(operation_id)
            .with_principal_sha256(PRINCIPAL.to_vec())
            .with_activation_signature_sha256(
                sha256(activation.approval_signature.as_slice())
                    .as_bytes()
                    .to_vec(),
            )
            .with_artifact_sha256(
                sha256(self.artifact.compact_jades.as_slice())
                    .as_bytes()
                    .to_vec(),
            );
        let input = Zeroizing::new(payload.encode_to_vec());
        let receipt = QualifiedSignatureCompletionReceipt::default()
            .with_claims(payload)
            .with_receipt_signature(
                sign_ed25519(&self.completion_secret, input.as_slice()).unwrap(),
            );
        Ok(QualifiedSigningProviderResult::Signed(Box::new(
            QualifiedSignatureProviderCompletion::default()
                .with_artifact(self.artifact.clone())
                .with_receipt(receipt),
        )))
    }
}

#[test]
fn qualified_signature_creation_reconciles_without_signing_again_and_returns_verified_bytes() {
    let fixture = fixture();
    let store = FixtureStore::default();
    let (key, secret) = approval_keypair();
    let (completion_key, completion_secret) =
        generate_ed25519_keypair_from_seed(&[0x71; 32]).unwrap();
    let workflow =
        QualifiedSignatureWorkflow::new(PRINCIPAL, key, completion_key.try_into().unwrap(), &store);
    let request = signature_request();
    workflow.request(&request, now()).unwrap();
    workflow
        .authorize(&sign_approval(activation_claims(&request), &secret), now())
        .unwrap();
    let command = CreateQualifiedSignature::default()
        .with_operation_id(OPERATION.to_vec())
        .with_expected_revision(2)
        .with_document(DOCUMENT.to_vec());
    let provider = LostReplyProvider {
        artifact: fixture.request.clone(),
        calls: RefCell::new(Vec::new()),
        completion_secret,
        wrong_operation: Cell::new(true),
    };
    let mut trust = fixture.trust();
    trust.observed_at = now();

    let different_document = command
        .clone()
        .with_document(b"substituted document".to_vec());
    assert!(matches!(
        workflow.create(&different_document, &provider, &trust),
        Err(Error::Authorization)
    ));
    assert!(provider.calls.borrow().is_empty());
    assert!(matches!(
        workflow.create(&command, &provider, &trust),
        Err(Error::Provider(QualifiedSigningProviderError::Unavailable))
    ));

    let query = GetQualifiedSignatureStatus::default().with_operation_id(OPERATION.to_vec());
    let pending = workflow.get_status(&query, now()).unwrap();
    assert_eq!(
        pending.state.as_known(),
        Some(QualifiedSignatureState::Signing)
    );
    trust.observed_at = now().checked_add(Duration::seconds(61)).unwrap();
    let retry = command.with_expected_revision(pending.revision);
    let wire = Zeroizing::new(retry.encode_to_vec());
    let decoded = CreateQualifiedSignature::decode(&mut wire.as_slice()).unwrap();
    assert!(matches!(
        workflow.create(&decoded, &provider, &trust),
        Err(Error::ProviderBinding)
    ));
    provider.wrong_operation.set(false);
    let completed = workflow.create(&decoded, &provider, &trust).unwrap();
    assert_eq!(completed.compact_jades.as_deref().unwrap(), JADES);
    let output = Zeroizing::new(completed.encode_to_vec());
    assert_eq!(
        QualifiedSignatureOperationResult::decode(&mut output.as_slice()).unwrap(),
        completed
    );
    assert_eq!(
        provider.calls.borrow().as_slice(),
        ["submit", "reconcile", "reconcile"]
    );
    let finished = workflow.get_status(&query, trust.observed_at).unwrap();
    assert_eq!(
        finished.achieved_level.as_known(),
        Some(SignatureLevel::Qualified)
    );
    assert_eq!(
        finished.state.as_known(),
        Some(QualifiedSignatureState::Completed)
    );
    assert_eq!(completed.status.as_option(), Some(&finished));
}

#[test]
fn signature_status_is_scoped_to_the_authenticated_principal_and_reports_expiry() {
    let store = FixtureStore::default();
    let (key, _) = approval_keypair();
    let owner = QualifiedSignatureWorkflow::new(PRINCIPAL, key, key, &store);
    let stranger = QualifiedSignatureWorkflow::new([0x55; 32], key, key, &store);
    owner.request(&signature_request(), now()).unwrap();
    let query = GetQualifiedSignatureStatus::default().with_operation_id(OPERATION.to_vec());
    assert!(matches!(
        stranger.get_status(&query, now()),
        Err(Error::NotFound)
    ));
    let encoded = Zeroizing::new(query.encode_to_vec());
    let decoded = GetQualifiedSignatureStatus::decode(&mut encoded.as_slice()).unwrap();
    let expired = owner
        .get_status(&decoded, now().checked_add(Duration::seconds(61)).unwrap())
        .unwrap();
    let wire = Zeroizing::new(expired.encode_to_vec());
    assert_eq!(
        QualifiedSignatureStatus::decode(&mut wire.as_slice()).unwrap(),
        expired
    );
    assert_eq!(
        expired.state.as_known(),
        Some(QualifiedSignatureState::Expired)
    );
    assert_eq!(expired.revision, 1);
}
