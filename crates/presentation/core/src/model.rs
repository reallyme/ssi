// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Presentation models deliberately do not implement Serde. A direct JSON
//! mapping would create a second wire contract for disclosure and proof data.
//! Use the generated protobuf messages and the bounded ProtoJSON codec at
//! transport boundaries.

use std::collections::BTreeMap;

include!("generated/model_models_api.rs");

include!("generated/model_domain_api.rs");

include!("generated/model_methods_api.rs");

impl ZkPresentation {
    fn freshness_impl(&self) -> &PresentationFreshness {
        match self {
            Self::Credential(value) => &value.freshness,
            Self::Persona(value) => &value.freshness,
            Self::CommonRoot(value) => &value.freshness,
        }
    }

    fn disclosures_impl(&self) -> &[ClaimDisclosure] {
        match self {
            Self::Credential(value) => &value.disclosures,
            Self::Persona(value) => &value.disclosures,
            Self::CommonRoot(value) => &value.disclosures,
        }
    }

    fn proof_mode_impl(&self) -> ZkPresentationProofMode {
        match self {
            Self::Credential(_) | Self::CommonRoot(_) => ZkPresentationProofMode::RequestBoundProof,
            Self::Persona(value) => value.evidence.proof_mode(),
        }
    }
}

impl ZkPersonaEvidence {
    fn proof_mode_impl(&self) -> ZkPresentationProofMode {
        match self {
            Self::RequestBound { .. } => ZkPresentationProofMode::RequestBoundProof,
            Self::Prepared(_) => ZkPresentationProofMode::PreparedProof,
        }
    }
}

/// Shared schema-defined disclosure mode.
pub use reallyme_ssi_proto::generated::proto::identity::credential::v1::DisclosureMode;

use reallyme_ssi_proto::generated::proto::identity::credential::v1::StatusPurpose as WirePurpose;

impl From<StatusPurpose> for WirePurpose {
    fn from(purpose: StatusPurpose) -> Self {
        match purpose {
            StatusPurpose::Unspecified => Self::STATUS_PURPOSE_UNSPECIFIED,
            StatusPurpose::Revocation => Self::STATUS_PURPOSE_REVOCATION,
            StatusPurpose::Suspension => Self::STATUS_PURPOSE_SUSPENSION,
        }
    }
}

impl From<WirePurpose> for StatusPurpose {
    fn from(purpose: WirePurpose) -> Self {
        match purpose {
            WirePurpose::STATUS_PURPOSE_UNSPECIFIED => Self::Unspecified,
            WirePurpose::STATUS_PURPOSE_REVOCATION => Self::Revocation,
            WirePurpose::STATUS_PURPOSE_SUSPENSION => Self::Suspension,
        }
    }
}
