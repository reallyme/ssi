// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;
use time::OffsetDateTime;

use envelopes_x509::{policy::X509Policy, X509Certificate, X509Chain};

//
// ------------------------------------------------------------
// Trust configuration & decision
// ------------------------------------------------------------
//

include!("generated/model_result_api.rs");

include!("generated/model_models_api.rs");

#[path = "model/trust_decision.rs"]
mod trust_decision;

include!("generated/model_domain_api.rs");

impl Default for CertificateStatusPolicy {
    fn default() -> Self {
        Self {
            leaf: StatusRequirement::Optional,
            intermediates: StatusRequirement::Optional,
            trust_anchor: StatusRequirement::Exempt,
        }
    }
}

impl Default for TrustEvaluationContext {
    fn default() -> Self {
        Self {
            purpose: TrustPurpose::Generic,
            policy_id: TrustPolicyId::GenericX509V1,
            status_policy: CertificateStatusPolicy::default(),
            source: None,
        }
    }
}

include!("generated/model_methods_api.rs");

impl TrustEvaluationContext {
    const fn purpose_policy_is_consistent_impl(&self) -> bool {
        matches!(
            (self.purpose, self.policy_id),
            (TrustPurpose::Generic, TrustPolicyId::GenericX509V1)
                | (TrustPurpose::QeaaIssuer, TrustPolicyId::EuQeaaV1)
                | (TrustPurpose::QwacTlsServer, TrustPolicyId::EuQwacV1)
                | (TrustPurpose::QsealSigner, TrustPolicyId::EuQsealV1)
                | (TrustPurpose::QesSigner, TrustPolicyId::EuQesV1)
                | (
                    TrustPurpose::TrustedListSigner,
                    TrustPolicyId::EuTrustedListSignerV1
                )
                | (
                    TrustPurpose::WalletAttestationIssuer,
                    TrustPolicyId::WalletAttestationIssuerV1
                )
                | (
                    TrustPurpose::JadesSigner,
                    TrustPolicyId::EtsiJadesBaselineBV1
                )
                | (
                    TrustPurpose::PidIssuance,
                    TrustPolicyId::EtsiTs1194126PidProviderV1
                )
                | (TrustPurpose::PidStatus, TrustPolicyId::EudiPidStatusV1)
                | (
                    TrustPurpose::EudiWalletProviderAttestation,
                    TrustPolicyId::EtsiTs1194126WalletProviderV1
                )
                | (
                    TrustPurpose::EudiWalletOrKeyStorageStatus,
                    TrustPolicyId::EudiWalletOrKeyStorageStatusV1
                )
                | (
                    TrustPurpose::WalletRelyingPartyAccessCertificate,
                    TrustPolicyId::EtsiTs1194118WrpacV1
                )
                | (
                    TrustPurpose::WalletRelyingPartyRegistrationCertificate,
                    TrustPolicyId::EtsiTs119475WrprcV1
                )
                | (
                    TrustPurpose::WalletRelyingPartyRegistrationCertificateStatus,
                    TrustPolicyId::EtsiTs119475WrprcStatusV1
                )
                | (
                    TrustPurpose::WalletRelyingPartyRegistrySigning,
                    TrustPolicyId::EudiTs5RegistryResponseSigningV1
                )
        )
    }
}

impl core::fmt::Debug for DirectTrustEntry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DirectTrustEntry")
            .field("certificate", &"<redacted>")
            .field("purpose", &self.purpose)
            .field("policy_id", &self.policy_id)
            .field("source", &self.source)
            .finish()
    }
}

impl Default for ChainLinkPolicy {
    fn default() -> Self {
        Self {
            require_dn_continuity: true,
            require_aki_ski_when_present: true,
        }
    }
}

include!("model/error_mapping.rs");

include!("generated/model_providers_api.rs");

#[cfg(test)]
#[path = "model_proto_error_tests.rs"]
mod proto_error_tests;
