// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::generated::legacy_disclosure_policy::{
    __buffa::oneof::legacy_predicate_operand::Kind, LegacyClaimsetAllowList, LegacyPredicateOctets,
    LegacyPredicateOperand, LegacyPredicateRange, LegacyPredicateSet, LegacyRequiredClaim,
    LegacyVpPolicy,
};
use reallyme_ssi_proto::{GuardedJsonLabel, GuardedJsonString};
use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};

use crate::model::{PredicateOperand, RequiredClaim, VpPolicy};

#[derive(Debug, thiserror::Error)]
enum PolicyProjectionError {
    #[error("invalid disclosure policy label")]
    InvalidLabel,
    #[error("invalid disclosure policy operand")]
    InvalidOperand,
}

impl de::Error for PolicyProjectionError {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::InvalidLabel
    }
}

// The domain enums already define their legacy spellings. The protobuf
// projection owns the record layout and treats those spellings as strings.
fn encode_label<T: Serialize>(value: &T) -> Result<GuardedJsonLabel, PolicyProjectionError> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(label)) => Ok(label.into()),
        _ => Err(PolicyProjectionError::InvalidLabel),
    }
}

fn decode_label<'a, T: Deserialize<'a>>(label: &'a str) -> Result<T, PolicyProjectionError> {
    T::deserialize(de::value::StrDeserializer::new(label))
}

impl Serialize for VpPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut wire = LegacyVpPolicy::default();
        for algorithm in &self.allowed_issuer_algorithms {
            wire.allowed_issuer_algorithms
                .push(encode_label(algorithm).map_err(ser::Error::custom)?);
        }
        for algorithm in &self.allowed_holder_algorithms {
            wire.allowed_holder_algorithms
                .push(encode_label(algorithm).map_err(ser::Error::custom)?);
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
        let wire = LegacyVpPolicy::deserialize(deserializer)?;
        let allowed_issuer_algorithms = wire
            .allowed_issuer_algorithms
            .iter()
            .map(|name| decode_label(name.as_ref()))
            .collect::<Result<_, _>>()
            .map_err(de::Error::custom)?;
        let allowed_holder_algorithms = wire
            .allowed_holder_algorithms
            .iter()
            .map(|name| decode_label(name.as_ref()))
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
            .with_mode(encode_label(&self.mode)?)
            .with_operand(self.operand.to_projection()))
    }

    fn validate_projection(wire: &LegacyRequiredClaim) -> Result<(), PolicyProjectionError> {
        decode_label::<reallyme_vp_core::DisclosureMode>(wire.mode.as_ref())?;
        PredicateOperand::validate_projection(
            wire.operand
                .as_option()
                .ok_or(PolicyProjectionError::InvalidOperand)?,
        )
    }

    fn from_projection(wire: &LegacyRequiredClaim) -> Result<Self, PolicyProjectionError> {
        let mode = decode_label(wire.mode.as_ref())?;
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
        let wire = LegacyRequiredClaim::deserialize(deserializer)?;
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
        let wire = LegacyPredicateOperand::deserialize(deserializer)?;
        Self::from_projection(&wire).map_err(de::Error::custom)
    }
}
