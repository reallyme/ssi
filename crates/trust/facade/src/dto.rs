// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Enumeration};
use reallyme_ssi_proto::generated::proto::identity::trust::v1 as trust_pb;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("dto/error.rs");
mod admit_decision;
mod evidence;

const MAX_TRUST_DECISION_FAILURES: usize = 32;
const MAX_TRUST_DECISION_PATH_CERTIFICATES: usize = 10;

include!("generated/dto_models_api.rs");

include!("generated/dto_methods_api.rs");

impl TrustDecision {
    const fn is_accepted_impl(&self) -> bool {
        self.accepted
    }

    const fn outcome_impl(&self) -> TrustDecisionOutcome {
        self.outcome
    }

    fn failures_impl(&self) -> &[TrustDecisionFailure] {
        self.failures.as_slice()
    }

    const fn evidence_impl(&self) -> &TrustDecisionEvidence {
        &self.evidence
    }
}

impl From<TrustDecisionFailure> for trust_pb::TrustDecisionFailure {
    fn from(failure: TrustDecisionFailure) -> Self {
        match failure {
            TrustDecisionFailure::NoValidPath => Self::TRUST_DECISION_FAILURE_NO_VALID_PATH,
            TrustDecisionFailure::ChainLinkPolicy => Self::TRUST_DECISION_FAILURE_CHAIN_LINK_POLICY,
            TrustDecisionFailure::Policy => Self::TRUST_DECISION_FAILURE_POLICY,
            TrustDecisionFailure::Status => Self::TRUST_DECISION_FAILURE_STATUS,
            TrustDecisionFailure::Signature => Self::TRUST_DECISION_FAILURE_SIGNATURE,
            TrustDecisionFailure::StatusRevoked => Self::TRUST_DECISION_FAILURE_STATUS_REVOKED,
            TrustDecisionFailure::StatusSuspended => Self::TRUST_DECISION_FAILURE_STATUS_SUSPENDED,
            TrustDecisionFailure::StatusUnknown => Self::TRUST_DECISION_FAILURE_STATUS_UNKNOWN,
            TrustDecisionFailure::StatusUnavailable => {
                Self::TRUST_DECISION_FAILURE_STATUS_UNAVAILABLE
            }
            TrustDecisionFailure::StatusStale => Self::TRUST_DECISION_FAILURE_STATUS_STALE,
            TrustDecisionFailure::StatusNotYetValid => {
                Self::TRUST_DECISION_FAILURE_STATUS_NOT_YET_VALID
            }
            TrustDecisionFailure::StatusMalformed => Self::TRUST_DECISION_FAILURE_STATUS_MALFORMED,
            TrustDecisionFailure::StatusInvalidSignature => {
                Self::TRUST_DECISION_FAILURE_STATUS_INVALID_SIGNATURE
            }
            TrustDecisionFailure::StatusUnsupported => {
                Self::TRUST_DECISION_FAILURE_STATUS_UNSUPPORTED
            }
            TrustDecisionFailure::SignatureIndeterminate => {
                Self::TRUST_DECISION_FAILURE_SIGNATURE_INDETERMINATE
            }
            TrustDecisionFailure::InvalidEvaluationTime => {
                Self::TRUST_DECISION_FAILURE_INVALID_EVALUATION_TIME
            }
            TrustDecisionFailure::PathSearchLimit => Self::TRUST_DECISION_FAILURE_PATH_SEARCH_LIMIT,
        }
    }
}

impl TryFrom<EnumValue<trust_pb::TrustDecisionFailure>> for TrustDecisionFailure {
    type Error = TrustProtoError;

    fn try_from(value: EnumValue<trust_pb::TrustDecisionFailure>) -> Result<Self, Self::Error> {
        match trust_pb::TrustDecisionFailure::from_i32(value.to_i32()) {
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_NO_VALID_PATH) => {
                Ok(Self::NoValidPath)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_CHAIN_LINK_POLICY) => {
                Ok(Self::ChainLinkPolicy)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_POLICY) => Ok(Self::Policy),
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS) => Ok(Self::Status),
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_SIGNATURE) => {
                Ok(Self::Signature)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_REVOKED) => {
                Ok(Self::StatusRevoked)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_SUSPENDED) => {
                Ok(Self::StatusSuspended)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_UNKNOWN) => {
                Ok(Self::StatusUnknown)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_UNAVAILABLE) => {
                Ok(Self::StatusUnavailable)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_STALE) => {
                Ok(Self::StatusStale)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_NOT_YET_VALID) => {
                Ok(Self::StatusNotYetValid)
            }
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_MALFORMED) => {
                Ok(Self::StatusMalformed)
            }
            Some(
                trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_INVALID_SIGNATURE,
            ) => Ok(Self::StatusInvalidSignature),
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_STATUS_UNSUPPORTED) => {
                Ok(Self::StatusUnsupported)
            }
            Some(
                trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_SIGNATURE_INDETERMINATE,
            ) => Ok(Self::SignatureIndeterminate),
            Some(
                trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_INVALID_EVALUATION_TIME,
            ) => Ok(Self::InvalidEvaluationTime),
            Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_PATH_SEARCH_LIMIT) => {
                Ok(Self::PathSearchLimit)
            }
            _ => Err(TrustProtoError::UnknownDecisionFailure),
        }
    }
}

impl From<TrustDecisionOutcome> for trust_pb::TrustDecisionOutcome {
    fn from(outcome: TrustDecisionOutcome) -> Self {
        match outcome {
            TrustDecisionOutcome::Trusted => Self::TRUST_DECISION_OUTCOME_TRUSTED,
            TrustDecisionOutcome::Rejected => Self::TRUST_DECISION_OUTCOME_REJECTED,
            TrustDecisionOutcome::Indeterminate => Self::TRUST_DECISION_OUTCOME_INDETERMINATE,
        }
    }
}

fn decision_outcome_from_proto(
    value: EnumValue<trust_pb::TrustDecisionOutcome>,
) -> Result<TrustDecisionOutcome, TrustProtoError> {
    match trust_pb::TrustDecisionOutcome::from_i32(value.to_i32()) {
        Some(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_TRUSTED) => {
            Ok(TrustDecisionOutcome::Trusted)
        }
        Some(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED) => {
            Ok(TrustDecisionOutcome::Rejected)
        }
        Some(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_INDETERMINATE) => {
            Ok(TrustDecisionOutcome::Indeterminate)
        }
        _ => Err(TrustProtoError::UnknownDecisionOutcome),
    }
}

impl From<TrustPurpose> for trust_pb::TrustPurpose {
    fn from(purpose: TrustPurpose) -> Self {
        match purpose {
            TrustPurpose::Generic => Self::TRUST_PURPOSE_GENERIC,
            TrustPurpose::QeaaIssuer => Self::TRUST_PURPOSE_QEAA_ISSUER,
            TrustPurpose::QwacTlsServer => Self::TRUST_PURPOSE_QWAC_TLS_SERVER,
            TrustPurpose::QsealSigner => Self::TRUST_PURPOSE_QSEAL_SIGNER,
            TrustPurpose::QesSigner => Self::TRUST_PURPOSE_QES_SIGNER,
            TrustPurpose::TrustedListSigner => Self::TRUST_PURPOSE_TRUSTED_LIST_SIGNER,
            TrustPurpose::WalletAttestationIssuer => Self::TRUST_PURPOSE_WALLET_ATTESTATION_ISSUER,
            TrustPurpose::JadesSigner => Self::TRUST_PURPOSE_JADES_SIGNER,
            TrustPurpose::PidIssuance => Self::TRUST_PURPOSE_PID_ISSUANCE,
            TrustPurpose::PidStatus => Self::TRUST_PURPOSE_PID_STATUS,
            TrustPurpose::EudiWalletProviderAttestation => {
                Self::TRUST_PURPOSE_EUDI_WALLET_PROVIDER_ATTESTATION
            }
            TrustPurpose::EudiWalletOrKeyStorageStatus => {
                Self::TRUST_PURPOSE_EUDI_WALLET_OR_KEY_STORAGE_STATUS
            }
            TrustPurpose::WalletRelyingPartyAccessCertificate => {
                Self::TRUST_PURPOSE_WALLET_RELYING_PARTY_ACCESS_CERTIFICATE
            }
            TrustPurpose::WalletRelyingPartyRegistrationCertificate => {
                Self::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRATION_CERTIFICATE
            }
            TrustPurpose::WalletRelyingPartyRegistrationCertificateStatus => {
                Self::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRATION_CERTIFICATE_STATUS
            }
            TrustPurpose::WalletRelyingPartyRegistrySigning => {
                Self::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRY_SIGNING
            }
        }
    }
}

fn trust_purpose_from_proto(
    value: EnumValue<trust_pb::TrustPurpose>,
) -> Result<TrustPurpose, TrustProtoError> {
    match trust_pb::TrustPurpose::from_i32(value.to_i32()) {
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC) => Ok(TrustPurpose::Generic),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_QEAA_ISSUER) => Ok(TrustPurpose::QeaaIssuer),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_QWAC_TLS_SERVER) => {
            Ok(TrustPurpose::QwacTlsServer)
        }
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_QSEAL_SIGNER) => Ok(TrustPurpose::QsealSigner),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_QES_SIGNER) => Ok(TrustPurpose::QesSigner),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_TRUSTED_LIST_SIGNER) => {
            Ok(TrustPurpose::TrustedListSigner)
        }
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_ATTESTATION_ISSUER) => {
            Ok(TrustPurpose::WalletAttestationIssuer)
        }
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_JADES_SIGNER) => Ok(TrustPurpose::JadesSigner),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_PID_ISSUANCE) => Ok(TrustPurpose::PidIssuance),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_PID_STATUS) => Ok(TrustPurpose::PidStatus),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_EUDI_WALLET_PROVIDER_ATTESTATION) => {
            Ok(TrustPurpose::EudiWalletProviderAttestation)
        }
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_EUDI_WALLET_OR_KEY_STORAGE_STATUS) => {
            Ok(TrustPurpose::EudiWalletOrKeyStorageStatus)
        }
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_ACCESS_CERTIFICATE) => {
            Ok(TrustPurpose::WalletRelyingPartyAccessCertificate)
        }
        Some(
            trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRATION_CERTIFICATE,
        ) => Ok(TrustPurpose::WalletRelyingPartyRegistrationCertificate),
        Some(
            trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRATION_CERTIFICATE_STATUS,
        ) => Ok(TrustPurpose::WalletRelyingPartyRegistrationCertificateStatus),
        Some(trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRY_SIGNING) => {
            Ok(TrustPurpose::WalletRelyingPartyRegistrySigning)
        }
        _ => Err(TrustProtoError::UnknownTrustPurpose),
    }
}

include!("dto/convert.rs");
include!("dto/semantics.rs");
