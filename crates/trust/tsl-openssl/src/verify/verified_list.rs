// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_trust_tsl_core::TrustedList;

use super::{
    TslOpenSslError, TslSignatureAlgorithm, TslSignerAuthorizationEvidence,
    TslSignerProfileEvidence, VerifiedTrustedList,
};

include!("generated/verified_list_methods_api.rs");

include!("generated/verified_list_boundary_api.rs");

impl VerifiedTrustedList {
    const fn list_impl(&self) -> &TrustedList {
        &self.list
    }

    const fn document_sha256_impl(&self) -> [u8; 32] {
        self.document_sha256
    }

    const fn signer_trust_impl(&self) -> &reallyme_trust_core::TrustDecision {
        &self.signer_trust
    }

    const fn signer_certificate_sha256_impl(&self) -> [u8; 32] {
        self.signer_certificate_sha256
    }

    fn key_info_certificate_sha256_impl(&self) -> &[[u8; 32]] {
        &self.key_info_certificate_sha256
    }

    const fn signer_authorization_impl(&self) -> TslSignerAuthorizationEvidence {
        self.signer_authorization
    }

    const fn signer_profile_impl(&self) -> Option<TslSignerProfileEvidence> {
        match self.signer_authorization {
            TslSignerAuthorizationEvidence::TrustedListOperatorProfile(evidence) => Some(evidence),
            TslSignerAuthorizationEvidence::AuthenticatedPointerCertificate(evidence) => {
                Some(evidence)
            }
            TslSignerAuthorizationEvidence::ExactExternalCertificate => None,
        }
    }

    const fn signature_algorithm_impl(&self) -> TslSignatureAlgorithm {
        self.signature_algorithm
    }

    fn validate_sequence_number_impl(
        &self,
        last_accepted_sequence_number: u64,
    ) -> Result<(), TslOpenSslError> {
        identity_trust_tsl_core::validate_tsl_sequence_number(
            &self.list,
            last_accepted_sequence_number,
        )
        .map_err(TslOpenSslError::TrustedList)
    }
}

impl core::fmt::Debug for VerifiedTrustedList {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("VerifiedTrustedList([REDACTED])")
    }
}
