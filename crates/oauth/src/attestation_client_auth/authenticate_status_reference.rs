// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authentication of signed WIA status references for maintenance checks.

use core::{fmt, str};

use reallyme_crypto::operations::constant_time::equal_fixed;
use reallyme_ssi_proto::generated::proto::identity::trust::v1::AuthenticateWalletAttestationStatusReferenceRequest;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::validate::validate_client_attestation_envelope;
use super::{
    AttestedClientKey, ClientAttestationPurpose, WalletAttestationTrustEvidence, SHA_256_BYTES,
};
use crate::jwt::CompactJwt;
use crate::validation::MAX_COMPACT_JWT_BYTES;
use crate::{ClientInstanceStatus, OauthError, OauthResult, Reason};

/// Host capability for verifying the WIA signer for a status-maintenance check.
pub trait WalletAttestationStatusVerifier {
    /// Verifies the signature of the exact compact WIA and establishes trust in
    /// the signing key under the Wallet Provider policy at `evaluated_at_unix`.
    /// For TS3, verify with the WIA's `x5c` leaf and evaluate its chain against
    /// the Wallet Provider's trusted-list entry. Construct the receipt with
    /// the DER SPKI that verified the signature. Allow an elapsed technical
    /// JWT expiry for this purpose. SSI checks the signed maintenance deadline.
    fn verify_wallet_attestation_for_status(
        &self,
        client_attestation: &CompactJwt,
        evaluated_at_unix: i64,
    ) -> OauthResult<WalletAttestationTrustEvidence>;
}

/// The exact signed Token Status List reference authenticated for one evaluation.
///
/// The publication reader must use the authenticated provider scope and exact
/// URI and index at [`Self::evaluated_at_unix`]. This receipt authenticates the
/// reference. The reader independently verifies the publication and resolves the
/// current status. Authenticate again when checking at a different time.
pub struct AuthenticatedWalletAttestationStatusReference {
    status: ClientInstanceStatus,
    trust_evidence: WalletAttestationTrustEvidence,
    evaluated_at_unix: i64,
}

impl Drop for AuthenticatedWalletAttestationStatusReference {
    fn drop(&mut self) {
        self.status.zeroize();
        self.trust_evidence.zeroize();
        self.evaluated_at_unix.zeroize();
    }
}

impl ZeroizeOnDrop for AuthenticatedWalletAttestationStatusReference {}

impl fmt::Debug for AuthenticatedWalletAttestationStatusReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthenticatedWalletAttestationStatusReference([REDACTED])")
    }
}

impl AuthenticatedWalletAttestationStatusReference {
    /// Signed Token Status List URI, index, and exclusive maintenance deadline.
    #[must_use]
    pub const fn status(&self) -> &ClientInstanceStatus {
        &self.status
    }

    /// The authenticated provider's source and signer, exact WIA digest, and
    /// effective trust freshness deadline.
    #[must_use]
    pub const fn trust_evidence(&self) -> &WalletAttestationTrustEvidence {
        &self.trust_evidence
    }

    /// Trusted Unix second at which this reference was authenticated.
    #[must_use]
    pub const fn evaluated_at_unix(&self) -> i64 {
        self.evaluated_at_unix
    }
}

/// Authenticates an exact WIA reference while its signed maintenance window is open.
///
/// The trusted host supplies the configured provider bindings, trusted clock,
/// and trust-age limit. The provider bindings come from trusted configuration,
/// independently of JWT claims. The verifier handles signature and signer trust.
pub fn authenticate_wallet_attestation_status_reference(
    request: &AuthenticateWalletAttestationStatusReferenceRequest,
    verifier: &dyn WalletAttestationStatusVerifier,
) -> OauthResult<AuthenticatedWalletAttestationStatusReference> {
    let invalid_request = OauthError::new(Reason::InvalidWalletAttestationStatusRequest);
    let expected_source =
        <&[u8; SHA_256_BYTES]>::try_from(request.expected_trust_source_id.as_ref())
            .map_err(|_| invalid_request)?;
    let expected_signer =
        <&[u8; SHA_256_BYTES]>::try_from(request.expected_signer_spki_sha256.as_ref())
            .map_err(|_| invalid_request)?;
    let now = request.evaluated_at_unix;
    let max_age = request.max_trust_evidence_age_seconds;
    if now <= 0
        || !(1..=super::MAX_ATTESTATION_TRUST_EVIDENCE_AGE_SECONDS).contains(&max_age)
        || request.compact_client_attestation.len() > MAX_COMPACT_JWT_BYTES
    {
        return Err(invalid_request);
    }
    let compact =
        str::from_utf8(request.compact_client_attestation.as_ref()).map_err(|_| invalid_request)?;
    let jwt = CompactJwt::new(compact.to_owned()).map_err(|_| invalid_request)?;
    validate_client_attestation_envelope(&jwt, now, ClientAttestationPurpose::StatusMaintenance)?;

    let mut evidence = verifier.verify_wallet_attestation_for_status(&jwt, now)?;
    evidence.validate_attestation_binding(&jwt)?;
    let source = evidence
        .decision_evidence()
        .source
        .ok_or(OauthError::new(Reason::InvalidAttestationReceipt))?;
    if !equal_fixed(&source.source_id, expected_source)
        || !equal_fixed(evidence.signer_spki_sha256(), expected_signer)
    {
        return Err(OauthError::new(
            Reason::WalletAttestationStatusProviderMismatch,
        ));
    }
    evidence.validate_freshness_at(now, max_age)?;

    // A signed locator can only serve as a WIA reference if the attestation
    // also carries its required Client Instance Key binding.
    drop(AttestedClientKey::from_client_attestation(&jwt)?);
    let status = ClientInstanceStatus::parse(&jwt)?.ok_or(OauthError::new(
        Reason::WalletAttestationStatusReferenceMissing,
    ))?;
    if now >= status.expires_at() {
        return Err(OauthError::new(
            Reason::WalletAttestationStatusMaintenanceExpired,
        ));
    }
    Ok(AuthenticatedWalletAttestationStatusReference {
        status,
        trust_evidence: evidence,
        evaluated_at_unix: now,
    })
}
