// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::Algorithm;
use reallyme_ssi_proto::generated::legacy_disclosure_policy::{
    __buffa::oneof::legacy_predicate_operand::Kind, LegacyAlgorithmJsonLabel,
    LegacyClaimsetAllowList, LegacyPredicateOctets, LegacyPredicateOperand, LegacyPredicateRange,
    LegacyPredicateSet, LegacyRequiredClaim, LegacyVpPolicy,
};
use reallyme_ssi_proto::GuardedJsonString;
use reallyme_ssi_proto::MAX_LEGACY_POLICY_ALGORITHMS;
use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};

use crate::model::{PredicateOperand, RequiredClaim, VpPolicy};

#[derive(Debug, thiserror::Error)]
enum PolicyProjectionError {
    #[error("invalid disclosure policy record")]
    InvalidRecord,
    #[error("invalid disclosure policy label")]
    InvalidLabel,
    #[error("invalid disclosure policy operand")]
    InvalidOperand,
    #[error("disclosure policy exceeds its resource bound")]
    ResourceLimit,
}

impl Serialize for VpPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Reject oversized native policies before allocating a projection.
        if self.allowed_issuer_algorithms.len() > MAX_LEGACY_POLICY_ALGORITHMS
            || self.allowed_holder_algorithms.len() > MAX_LEGACY_POLICY_ALGORITHMS
        {
            return Err(ser::Error::custom(PolicyProjectionError::ResourceLimit));
        }
        let mut wire = LegacyVpPolicy::default();
        for algorithm in &self.allowed_issuer_algorithms {
            wire.allowed_issuer_algorithms.push(
                LegacyAlgorithmJsonLabel::from_crypto_algorithm_identifier(&algorithm.to_proto())
                    .ok_or_else(|| ser::Error::custom(PolicyProjectionError::InvalidLabel))?
                    .legacy_json_name()
                    .ok_or_else(|| ser::Error::custom(PolicyProjectionError::InvalidLabel))?
                    .into(),
            );
        }
        for algorithm in &self.allowed_holder_algorithms {
            wire.allowed_holder_algorithms.push(
                LegacyAlgorithmJsonLabel::from_crypto_algorithm_identifier(&algorithm.to_proto())
                    .ok_or_else(|| ser::Error::custom(PolicyProjectionError::InvalidLabel))?
                    .legacy_json_name()
                    .ok_or_else(|| ser::Error::custom(PolicyProjectionError::InvalidLabel))?
                    .into(),
            );
        }
        wire.allow_sd_jwt = self.allow_sd_jwt;
        wire.allow_zk = self.allow_zk;
        wire.allow_mdoc = self.allow_mdoc;
        for claim in &self.required_claims {
            wire.required_claims
                .push(claim.to_projection().map_err(ser::Error::custom)?);
        }
        if let Some(claimsets) = &self.allowed_claimsets {
            let mut list = LegacyClaimsetAllowList::default();
            list.claimsets = claimsets
                .iter()
                .cloned()
                .map(GuardedJsonString::from)
                .collect();
            wire = wire.with_allowed_claimsets(list);
        }
        wire.require_status = self.require_status;
        wire.max_status_age_seconds = self.max_status_age_seconds;
        wire.require_qeaa = self.require_qeaa;
        wire.min_qeaa_profile = self.min_qeaa_profile.clone().map(GuardedJsonString::from);
        wire.min_identity_proofing_level = self.min_identity_proofing_level;
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VpPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyVpPolicy::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(PolicyProjectionError::InvalidRecord))?;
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
            .collect::<Result<_, _>>()
            .map_err(de::Error::custom)?;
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
            .collect::<Result<_, _>>()
            .map_err(de::Error::custom)?;
        for claim in &wire.required_claims {
            // Validate the complete guarded projection before copying policy
            // values into the caller's domain model.
            RequiredClaim::validate_projection(claim).map_err(de::Error::custom)?;
        }
        let required_claims = wire
            .required_claims
            .iter()
            .map(RequiredClaim::from_projection)
            .collect::<Result<_, _>>()
            .map_err(de::Error::custom)?;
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

impl Serialize for RequiredClaim {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_projection()
            .map_err(ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RequiredClaim {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyRequiredClaim::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(PolicyProjectionError::InvalidRecord))?;
        Self::from_projection(&wire).map_err(de::Error::custom)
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

impl Serialize for PredicateOperand {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_projection().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PredicateOperand {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyPredicateOperand::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(PolicyProjectionError::InvalidOperand))?;
        Self::from_projection(&wire).map_err(de::Error::custom)
    }
}
