// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared validated trust receipts; conversion and redaction have one owner.

pub use reallyme_trust::dto::{
    AuthorizationPurpose, CertificatePosition, CertificateStatus, CertificateStatusEvidence,
    TrustAnchorEvidence, TrustAnchorKind, TrustAnchorsDer, TrustDecision, TrustDecisionEvidence,
    TrustDecisionFailure, TrustDecisionOutcome, TrustPolicyId, TrustProtoError, TrustPurpose,
    TrustSourceEvidence, X509CertificateDer, X509ChainDer,
};

#[cfg(test)]
#[path = "dto_proto_tests.rs"]
mod proto_tests;
