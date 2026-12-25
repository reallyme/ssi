// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::PolicyProjectionError;
use identity_core_primitives::Algorithm;
use reallyme_ssi_proto::generated::legacy_disclosure_policy::{
    __buffa::oneof::legacy_predicate_operand::Kind, LegacyAlgorithmJsonLabel,
    LegacyClaimsetAllowList, LegacyPredicateOctets, LegacyPredicateOperand, LegacyPredicateRange,
    LegacyPredicateSet, LegacyRequiredClaim, LegacyVpPolicy,
};
use reallyme_ssi_proto::GuardedJsonString;
use reallyme_ssi_proto::MAX_LEGACY_POLICY_ALGORITHMS;

use crate::model::{PredicateOperand, RequiredClaim, VpPolicy};

impl TryFrom<&VpPolicy> for LegacyVpPolicy {
    type Error = PolicyProjectionError;

    fn try_from(value: &VpPolicy) -> Result<Self, Self::Error> {
        // Reject oversized native policies before allocating a projection.
        if value.allowed_issuer_algorithms.len() > MAX_LEGACY_POLICY_ALGORITHMS
            || value.allowed_holder_algorithms.len() > MAX_LEGACY_POLICY_ALGORITHMS
        {
            return Err(PolicyProjectionError::ResourceLimit);
        }
        let mut wire = LegacyVpPolicy::default();
        for algorithm in &value.allowed_issuer_algorithms {
            wire.allowed_issuer_algorithms.push(
                LegacyAlgorithmJsonLabel::from_crypto_algorithm_identifier(&algorithm.to_proto())
                    .ok_or(PolicyProjectionError::InvalidLabel)?
                    .legacy_json_name()
                    .ok_or(PolicyProjectionError::InvalidLabel)?
                    .into(),
            );
        }
        for algorithm in &value.allowed_holder_algorithms {
            wire.allowed_holder_algorithms.push(
                LegacyAlgorithmJsonLabel::from_crypto_algorithm_identifier(&algorithm.to_proto())
                    .ok_or(PolicyProjectionError::InvalidLabel)?
                    .legacy_json_name()
                    .ok_or(PolicyProjectionError::InvalidLabel)?
                    .into(),
            );
        }
        wire.allow_sd_jwt = value.allow_sd_jwt;
        wire.allow_zk = value.allow_zk;
        wire.allow_mdoc = value.allow_mdoc;
        for claim in &value.required_claims {
            wire.required_claims.push(claim.to_projection()?);
        }
        if let Some(claimsets) = &value.allowed_claimsets {
            let mut list = LegacyClaimsetAllowList::default();
            list.claimsets = claimsets
                .iter()
                .cloned()
                .map(GuardedJsonString::from)
                .collect();
            wire = wire.with_allowed_claimsets(list);
        }
        wire.require_status = value.require_status;
        wire.max_status_age_seconds = value.max_status_age_seconds;
        wire.require_qeaa = value.require_qeaa;
        wire.min_qeaa_profile = value.min_qeaa_profile.clone().map(GuardedJsonString::from);
        wire.min_identity_proofing_level = value.min_identity_proofing_level;
        Ok(wire)
    }
}

impl TryFrom<&LegacyVpPolicy> for VpPolicy {
    type Error = PolicyProjectionError;

    fn try_from(wire: &LegacyVpPolicy) -> Result<Self, Self::Error> {
        let allowed_issuer_algorithms = wire
            .allowed_issuer_algorithms
            .iter()
            .map(|label| {
                LegacyAlgorithmJsonLabel::from_legacy_json_name(label.as_ref())
                    .ok_or(PolicyProjectionError::InvalidLabel)
                    .and_then(|value| {
                        value
                            .crypto_algorithm_identifier()
                            .ok_or(PolicyProjectionError::InvalidLabel)
                            .and_then(|canonical| {
                                Algorithm::from_proto(&canonical)
                                    .map_err(|_| PolicyProjectionError::InvalidLabel)
                            })
                    })
            })
            .collect::<Result<_, _>>()?;
        let allowed_holder_algorithms = wire
            .allowed_holder_algorithms
            .iter()
            .map(|label| {
                LegacyAlgorithmJsonLabel::from_legacy_json_name(label.as_ref())
                    .ok_or(PolicyProjectionError::InvalidLabel)
                    .and_then(|value| {
                        value
                            .crypto_algorithm_identifier()
                            .ok_or(PolicyProjectionError::InvalidLabel)
                            .and_then(|canonical| {
                                Algorithm::from_proto(&canonical)
                                    .map_err(|_| PolicyProjectionError::InvalidLabel)
                            })
                    })
            })
            .collect::<Result<_, _>>()?;
        for claim in &wire.required_claims {
            // Validate the complete guarded projection before copying policy
            // values into the caller's domain model.
            RequiredClaim::validate_projection(claim)?;
        }
        let required_claims = wire
            .required_claims
            .iter()
            .map(RequiredClaim::from_projection)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            allowed_issuer_algorithms,
            allowed_holder_algorithms,
            allow_sd_jwt: wire.allow_sd_jwt,
            allow_zk: wire.allow_zk,
            allow_mdoc: wire.allow_mdoc,
            required_claims,
            allowed_claimsets: wire.allowed_claimsets.as_option().map(|list| {
                list.claimsets
                    .iter()
                    .map(|id| id.as_ref().to_owned())
                    .collect()
            }),
            require_status: wire.require_status,
            max_status_age_seconds: wire.max_status_age_seconds,
            require_qeaa: wire.require_qeaa,
            min_qeaa_profile: wire
                .min_qeaa_profile
                .as_ref()
                .map(|id| id.as_ref().to_owned()),
            min_identity_proofing_level: wire.min_identity_proofing_level,
        })
    }
}

impl RequiredClaim {
    fn to_projection(&self) -> Result<LegacyRequiredClaim, PolicyProjectionError> {
        Ok(LegacyRequiredClaim::default()
            .with_claim_path(self.claim_path.clone())
            .with_mode(
                self.mode
                    .legacy_json_name()
                    .ok_or(PolicyProjectionError::InvalidLabel)?,
            )
            .with_operand(self.operand.to_projection()))
    }

    fn validate_projection(wire: &LegacyRequiredClaim) -> Result<(), PolicyProjectionError> {
        if reallyme_vp_core::DisclosureMode::from_legacy_json_name(wire.mode.as_ref()).is_none() {
            return Err(PolicyProjectionError::InvalidLabel);
        }
        PredicateOperand::validate_projection(
            wire.operand
                .as_option()
                .ok_or(PolicyProjectionError::InvalidOperand)?,
        )
    }

    fn from_projection(wire: &LegacyRequiredClaim) -> Result<Self, PolicyProjectionError> {
        let mode = reallyme_vp_core::DisclosureMode::from_legacy_json_name(wire.mode.as_ref())
            .ok_or(PolicyProjectionError::InvalidLabel)?;
        let operand = PredicateOperand::from_projection(
            wire.operand
                .as_option()
                .ok_or(PolicyProjectionError::InvalidOperand)?,
        )?;
        Ok(Self {
            claim_path: wire.claim_path.as_ref().to_owned(),
            mode,
            operand,
        })
    }
}

impl PredicateOperand {
    fn to_projection(&self) -> LegacyPredicateOperand {
        let kind = match self {
            Self::None => Kind::None(true),
            Self::Value(value) => Kind::Value(Box::new(
                LegacyPredicateOctets::default().with_octets(value.clone()),
            )),
            Self::Threshold(value) => Kind::Threshold(*value),
            Self::Range { min, max } => Kind::Range(Box::new(
                LegacyPredicateRange::default()
                    .with_min(*min)
                    .with_max(*max),
            )),
            Self::Set(values) => {
                let mut set = LegacyPredicateSet::default();
                set.values = values
                    .iter()
                    .map(|value| LegacyPredicateOctets::default().with_octets(value.clone()))
                    .collect();
                Kind::Set(Box::new(set))
            }
        };
        LegacyPredicateOperand::default().with_kind(kind)
    }

    fn validate_projection(wire: &LegacyPredicateOperand) -> Result<(), PolicyProjectionError> {
        match &wire.kind {
            Some(Kind::None(false)) | None => Err(PolicyProjectionError::InvalidOperand),
            Some(_) => Ok(()),
        }
    }

    fn from_projection(wire: &LegacyPredicateOperand) -> Result<Self, PolicyProjectionError> {
        match &wire.kind {
            Some(Kind::None(true)) => Ok(Self::None),
            Some(Kind::Value(value)) => Ok(Self::Value(value.octets.to_vec())),
            Some(Kind::Threshold(value)) => Ok(Self::Threshold(*value)),
            Some(Kind::Range(range)) => Ok(Self::Range {
                min: range.min,
                max: range.max,
            }),
            Some(Kind::Set(set)) => Ok(Self::Set(
                set.values
                    .iter()
                    .map(|value| value.octets.to_vec())
                    .collect(),
            )),
            Some(Kind::None(false)) | None => Err(PolicyProjectionError::InvalidOperand),
        }
    }
}

impl TryFrom<&RequiredClaim> for LegacyRequiredClaim {
    type Error = PolicyProjectionError;

    fn try_from(value: &RequiredClaim) -> Result<Self, Self::Error> {
        value.to_projection()
    }
}

impl From<&PredicateOperand> for LegacyPredicateOperand {
    fn from(value: &PredicateOperand) -> Self {
        value.to_projection()
    }
}

impl TryFrom<&LegacyRequiredClaim> for RequiredClaim {
    type Error = PolicyProjectionError;

    fn try_from(value: &LegacyRequiredClaim) -> Result<Self, Self::Error> {
        Self::from_projection(value)
    }
}

impl TryFrom<&str> for RequiredClaim {
    type Error = PolicyProjectionError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyRequiredClaim = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| Self::Error::InvalidRecord)?;
        Self::try_from(&wire)
    }
}

impl TryFrom<&LegacyPredicateOperand> for PredicateOperand {
    type Error = PolicyProjectionError;

    fn try_from(value: &LegacyPredicateOperand) -> Result<Self, Self::Error> {
        Self::from_projection(value)
    }
}

impl TryFrom<&str> for PredicateOperand {
    type Error = PolicyProjectionError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyPredicateOperand = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| Self::Error::InvalidOperand)?;
        Self::try_from(&wire)
    }
}

impl TryFrom<&str> for VpPolicy {
    type Error = PolicyProjectionError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyVpPolicy = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| Self::Error::InvalidRecord)?;
        Self::try_from(&wire)
    }
}
