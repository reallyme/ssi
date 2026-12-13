// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    wallet_assurance::Kind, WalletAssurance,
};
use thiserror::Error;

const MAX_WALLET_ASSURANCE_EVIDENCE_BYTES: usize = 256 * 1024;

/// Structural validation failures for the wallet assurance input.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum WalletAssuranceError {
    /// An explicit choice is required even when no attestation is presented.
    #[error("missing wallet assurance choice")]
    MissingChoice,
    /// An attestation variant requires nonempty evidence.
    #[error("missing wallet attestation evidence")]
    EmptyEvidence,
    /// The attestation exceeds the wallet assurance input budget.
    #[error("wallet attestation exceeds the evidence size limit")]
    EvidenceTooLarge,
}

/// Admit a wallet assurance choice before profile-specific attestation verification.
pub fn validate_wallet_assurance(assurance: &WalletAssurance) -> Result<(), WalletAssuranceError> {
    let evidence = match assurance.kind.as_ref() {
        Some(Kind::None(_)) => return Ok(()),
        Some(Kind::WalletUnitAttestation(bytes) | Kind::WalletInstanceAttestation(bytes)) => bytes,
        None => return Err(WalletAssuranceError::MissingChoice),
    };
    if evidence.is_empty() {
        return Err(WalletAssuranceError::EmptyEvidence);
    }
    if evidence.len() > MAX_WALLET_ASSURANCE_EVIDENCE_BYTES {
        return Err(WalletAssuranceError::EvidenceTooLarge);
    }
    Ok(())
}

#[cfg(test)]
#[path = "validate_wallet_assurance_tests.rs"]
mod tests;
