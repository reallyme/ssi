// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use identity_core_primitives::Algorithm;
use reallyme_disclosure_policy::{
    EvaluationContext, ExtractedDisclosure, QeaaContext, StatusContext, VpPolicy,
};
use reallyme_vp_core::{
    ClaimDisclosure, DisclosureMode, MdocPresentation, Presentation, PresentationBinding,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{PresentationCommandReason, VpApiError};
use crate::{validate_vp, VpVerificationOutcome};

/// Taxonomy presentation verification decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PresentationDecision {
    /// Presentation satisfies all mandatory local checks.
    Allow,
    /// Presentation failed at least one mandatory local check.
    Deny,
    /// Local evidence is insufficient to reach a terminal decision.
    Indeterminate,
    /// Caller policy requires review.
    Review,
}

/// Presentation check outcome.
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PresentationCheckOutcome {
    /// Check passed.
    Pass,
    /// Check failed.
    Fail,
    /// Check was skipped because it was not applicable or not requested.
    Skipped,
    /// Evidence was insufficient for a terminal result.
    Indeterminate,
}

/// Presentation check severity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PresentationCheckSeverity {
    /// Informational check.
    Info,
    /// Non-fatal warning.
    Warning,
    /// Error-level validation issue.
    Error,
    /// Fatal validation issue.
    Fatal,
}

/// Presentation verification check name from the taxonomy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PresentationCheckName {
    /// OAuth or response-mode state binding.
    State,
    /// Nonce or challenge binding.
    Nonce,
    /// Audience binding.
    Audience,
    /// Response URI binding.
    ResponseUri,
    /// Envelope/proof signature verification.
    Signature,
    /// Origin binding.
    OriginBinding,
    /// Holder binding.
    HolderBinding,
    /// Key binding.
    KeyBinding,
    /// Disclosure extraction and required-claim checks.
    Disclosures,
    /// Credential status evidence.
    CredentialStatus,
    /// Issuer trust evidence.
    IssuerTrust,
    /// Wallet trust evidence.
    WalletTrust,
    /// Verifier policy evaluation.
    VerifierPolicy,
    /// Transaction-data binding.
    TransactionData,
    /// Age-over attestation validation.
    AgeOverAttestation,
}

/// Stable non-PII presentation check code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PresentationCheckCode {
    /// Check completed successfully.
    Ok,
    /// Required evidence is missing.
    EvidenceRequired,
    /// Expected binding value did not match.
    BindingMismatch,
    /// Presentation proof or signature failed validation.
    InvalidProof,
    /// Disclosure facts failed policy.
    InvalidDisclosure,
    /// Credential status failed policy.
    InvalidCredentialStatus,
    /// Trust evidence failed or was absent.
    InvalidTrust,
    /// Verifier policy rejected the presentation.
    PolicyRejected,
    /// Input shape was malformed.
    InvalidInput,
}

/// One presentation check result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PresentationCheckResult {
    /// Stable check name.
    pub name: PresentationCheckName,
    /// Check outcome.
    pub outcome: PresentationCheckOutcome,
    /// Check severity.
    pub severity: PresentationCheckSeverity,
    /// Stable non-PII code.
    pub code: PresentationCheckCode,
    /// Whether this check is mandatory for the aggregate decision.
    pub mandatory: bool,
}

/// Expected presentation binding values.
#[derive(Default, Eq, PartialEq)]
pub struct PresentationExpected {
    /// Optional response state.
    pub state: Option<String>,
    /// Optional 32-byte nonce/challenge.
    pub nonce: Option<[u8; 32]>,
    /// Optional 32-byte audience hash.
    pub audience_hash: Option<[u8; 32]>,
    /// Optional response URI.
    pub response_uri: Option<String>,
    /// Optional transaction-data digest.
    pub transaction_data_hash: Option<[u8; 32]>,
}

impl core::fmt::Debug for PresentationExpected {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationExpected(<redacted>)")
    }
}

impl Zeroize for PresentationExpected {
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.nonce.zeroize();
        self.audience_hash.zeroize();
        self.response_uri.zeroize();
        self.transaction_data_hash.zeroize();
    }
}

impl Drop for PresentationExpected {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationExpected {}

/// Verification time context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PresentationVerificationContext {
    /// Evaluation time as Unix seconds.
    pub evaluation_time_unix: u64,
    /// Presentation receipt time as Unix seconds, if available.
    pub presentation_time_unix: Option<u64>,
}

impl PresentationVerificationContext {
    /// Construct an ordered context when the protocol requires a receipt time.
    pub fn try_new(
        evaluation_time_unix: u64,
        presentation_time_unix: u64,
    ) -> Result<Self, VpApiError> {
        Self::try_new_with_optional_receipt(evaluation_time_unix, Some(presentation_time_unix))
    }

    /// Construct a context for evaluating authenticated facts with optional
    /// receipt time. A supplied receipt must be non-zero and no later than
    /// the non-zero evaluation time.
    ///
    /// Protocol adapters remain responsible for enforcing any receipt-time
    /// prerequisites before supplying verified facts.
    pub fn try_new_with_optional_receipt(
        evaluation_time_unix: u64,
        presentation_time_unix: Option<u64>,
    ) -> Result<Self, VpApiError> {
        let context = Self {
            evaluation_time_unix,
            presentation_time_unix,
        };
        if !context.is_valid() {
            return Err(VpApiError::InvalidCommand(
                PresentationCommandReason::InvalidBinding,
            ));
        }
        Ok(context)
    }

    pub(crate) fn is_valid(self) -> bool {
        self.evaluation_time_unix != 0
            && self.presentation_time_unix.is_none_or(|received_at| {
                received_at != 0 && received_at <= self.evaluation_time_unix
            })
    }
}

/// Disclosure fact supplied by an envelope-specific verifier.
#[derive(Eq, PartialEq)]
pub struct PresentationDisclosureFact {
    /// Canonical claim path.
    pub claim_path: String,
    /// Disclosure mode satisfied by the presentation.
    pub mode: DisclosureMode,
    /// Authenticated public operand carried by a predicate proof.
    pub operand: reallyme_disclosure_policy::PredicateOperand,
}

/// Status fact supplied by a credential-status verifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PresentationStatusFact {
    /// Whether status was checked successfully.
    pub checked: bool,
    /// Whether the credential was revoked.
    pub revoked: bool,
    /// Whether the credential was suspended.
    pub suspended: bool,
    /// Age of status material, if known.
    pub age_seconds: Option<u64>,
}

impl Zeroize for PresentationStatusFact {
    fn zeroize(&mut self) {
        self.checked = false;
        self.revoked = false;
        self.suspended = false;
        self.age_seconds.zeroize();
    }
}

/// QEAA fact supplied by a credential/audit verifier.
#[derive(Eq, PartialEq)]
pub struct PresentationQeaaFact {
    /// Whether QEAA evidence was verified.
    pub verified: bool,
    /// Validated QEAA profile identifier.
    pub profile: Option<String>,
    /// Identity proofing rank.
    pub identity_proofing_rank: Option<u32>,
}

impl core::fmt::Debug for PresentationQeaaFact {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationQeaaFact(<redacted>)")
    }
}

impl Zeroize for PresentationQeaaFact {
    fn zeroize(&mut self) {
        self.verified = false;
        self.profile.zeroize();
        self.identity_proofing_rank.zeroize();
    }
}

impl Drop for PresentationQeaaFact {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationQeaaFact {}

/// Caller-supplied facts used only by the presentation policy evaluator.
///
/// These fields are not cryptographic capabilities. Protocol adapters must
/// derive them from their own authenticated receipts and must retain the exact
/// artifact, request, audience, nonce, and verifier-time binding themselves.
#[derive(Eq, PartialEq)]
pub struct PresentationVerificationFacts {
    /// Whether holder binding was verified by the protocol/envelope layer.
    pub binding_ok: bool,
    /// Nonce authenticated by the envelope-specific verifier.
    ///
    /// SD-JWT and mdoc callers must provide the exact 32-byte value recovered
    /// from the verified holder-binding proof. A general `binding_ok` bit is
    /// insufficient because it does not identify which verifier challenge was
    /// authenticated.
    pub verified_nonce: Option<[u8; 32]>,
    /// Audience digest authenticated by the envelope-specific verifier.
    ///
    /// This is compared to the request expectation independently from the
    /// nonce so one successful binding check cannot stand in for both values.
    pub verified_audience_hash: Option<[u8; 32]>,
    /// Whether envelope proof or signature verification succeeded.
    pub proof_verified: bool,
    /// Whether key binding was verified when applicable.
    pub key_binding_ok: Option<bool>,
    /// Whether issuer trust evidence was verified.
    pub issuer_trust_ok: Option<bool>,
    /// Whether wallet trust evidence was verified.
    pub wallet_trust_ok: Option<bool>,
    /// Whether transaction data was verified when applicable.
    pub transaction_data_ok: Option<bool>,
    /// Whether age-over attestation was verified when applicable.
    pub age_over_attestation_ok: Option<bool>,
    /// Whether the response `state` matched the expected state.
    ///
    /// Required whenever [`PresentationExpected::state`] is set; the verifier
    /// never infers a state binding from the expected value alone.
    pub state_ok: Option<bool>,
    /// Whether the response was delivered to the expected response URI.
    ///
    /// Required whenever [`PresentationExpected::response_uri`] is set.
    pub response_uri_ok: Option<bool>,
    /// Issuer signature algorithm.
    pub issuer_algorithm: Algorithm,
    /// Holder binding algorithm.
    pub holder_algorithm: Algorithm,
    /// Credential claimset identifier.
    pub claimset_id: String,
    /// Disclosure facts extracted by the envelope verifier.
    pub disclosures: Vec<PresentationDisclosureFact>,
    /// Optional status fact.
    pub status: Option<PresentationStatusFact>,
    /// Optional QEAA fact.
    pub qeaa: Option<PresentationQeaaFact>,
}

impl core::fmt::Debug for PresentationVerificationFacts {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationVerificationFacts(<redacted>)")
    }
}

impl Zeroize for PresentationVerificationFacts {
    fn zeroize(&mut self) {
        self.binding_ok = false;
        self.verified_nonce.zeroize();
        self.verified_audience_hash.zeroize();
        self.proof_verified = false;
        self.key_binding_ok.zeroize();
        self.issuer_trust_ok.zeroize();
        self.wallet_trust_ok.zeroize();
        self.transaction_data_ok.zeroize();
        self.age_over_attestation_ok.zeroize();
        self.state_ok.zeroize();
        self.response_uri_ok.zeroize();
        self.issuer_algorithm = Algorithm::Ed25519;
        self.holder_algorithm = Algorithm::Ed25519;
        self.claimset_id.zeroize();
        self.disclosures.zeroize();
        self.status.zeroize();
        self.qeaa.zeroize();
    }
}

impl Drop for PresentationVerificationFacts {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationVerificationFacts {}

/// Request for `presentations.request`.
#[derive(Eq, PartialEq)]
pub struct PresentationRequestCreateRequest {
    /// Verifier nonce/challenge.
    pub nonce: [u8; 32],
    /// Response state.
    pub state: String,
    /// Audience identifier or verifier client id.
    pub audience: String,
    /// Response URI for direct-post or callback flows.
    pub response_uri: Option<String>,
    /// Requested claims.
    pub required_claims: Vec<PresentationDisclosureFact>,
    /// Expiration time as Unix seconds.
    pub expires_at_unix: u64,
    /// Human-readable purpose text.
    pub purpose: Option<String>,
}

impl core::fmt::Debug for PresentationRequestCreateRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationRequestCreateRequest(<redacted>)")
    }
}

impl Zeroize for PresentationRequestCreateRequest {
    fn zeroize(&mut self) {
        self.nonce.zeroize();
        self.state.zeroize();
        self.audience.zeroize();
        self.response_uri.zeroize();
        for disclosure in &mut self.required_claims {
            disclosure.claim_path.zeroize();
            disclosure.mode = DisclosureMode::Unspecified;
        }
        self.required_claims.clear();
        self.expires_at_unix.zeroize();
        self.purpose.zeroize();
    }
}

impl Drop for PresentationRequestCreateRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationRequestCreateRequest {}

/// Record returned by `presentations.request`.
#[derive(Eq, PartialEq)]
pub struct PresentationRequestRecord {
    /// Created request.
    pub request: PresentationRequestCreateRequest,
    /// Creation time as Unix seconds.
    pub created_at_unix: u64,
}

impl core::fmt::Debug for PresentationRequestRecord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PresentationRequestRecord(<redacted>)")
    }
}

impl Zeroize for PresentationRequestRecord {
    fn zeroize(&mut self) {
        self.request.zeroize();
        self.created_at_unix.zeroize();
    }
}

impl Drop for PresentationRequestRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationRequestRecord {}
