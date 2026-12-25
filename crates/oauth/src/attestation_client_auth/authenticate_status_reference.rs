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

include!("generated/authenticate_status_reference_providers_api.rs");

include!("generated/authenticate_status_reference_models_api.rs");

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

include!("generated/authenticate_status_reference_methods_api.rs");

impl AuthenticatedWalletAttestationStatusReference {
    const fn status_impl(&self) -> &ClientInstanceStatus {
        &self.status
    }

    const fn trust_evidence_impl(&self) -> &WalletAttestationTrustEvidence {
        &self.trust_evidence
    }

    const fn evaluated_at_unix_impl(&self) -> i64 {
        self.evaluated_at_unix
    }
}

fn authenticate_wallet_attestation_status_reference_impl(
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
