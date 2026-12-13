// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_revocation::{
    LegacyCompositeRevocationPolicy, LegacyOcspPolicy, LegacyRevocationEvidenceMeta,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::model::{
    CompositeRevocationPolicy, OcspPolicy, RevocationEvidenceMeta, RevocationSource, SoftFailMode,
};

#[derive(Debug, thiserror::Error)]
enum LegacyRevocationError {
    #[error("invalid revocation record")]
    InvalidRecord,
    #[error("invalid revocation policy or source label")]
    InvalidLabel,
    #[error("missing OCSP policy")]
    MissingOcspPolicy,
}

impl OcspPolicy {
    fn to_projection(self) -> LegacyOcspPolicy {
        let mut wire = LegacyOcspPolicy::default()
            .with_require_next_update(self.require_next_update)
            .with_allowed_skew_secs(self.allowed_skew_secs);
        wire.max_age_secs = self.max_age_secs;
        wire
    }

    fn from_projection(wire: &LegacyOcspPolicy) -> Self {
        Self {
            require_next_update: wire.require_next_update,
            max_age_secs: wire.max_age_secs,
            allowed_skew_secs: wire.allowed_skew_secs,
        }
    }
}

impl Serialize for OcspPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_projection().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OcspPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyOcspPolicy::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(LegacyRevocationError::InvalidRecord))?;
        Ok(Self::from_projection(&wire))
    }
}

impl Serialize for CompositeRevocationPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyCompositeRevocationPolicy::default()
            .with_prefer_ocsp(self.prefer_ocsp)
            .with_prefer_crl(self.prefer_crl)
            .with_prefer_statuslist(self.prefer_statuslist)
            .with_soft_fail(
                self.soft_fail.legacy_json_name().ok_or_else(|| {
                    serde::ser::Error::custom(LegacyRevocationError::InvalidLabel)
                })?,
            )
            .with_now_unix(self.now_unix)
            .with_ocsp(self.ocsp.to_projection())
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CompositeRevocationPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyCompositeRevocationPolicy::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(LegacyRevocationError::InvalidRecord))?;
        let ocsp = wire
            .ocsp
            .as_option()
            .ok_or_else(|| de::Error::custom(LegacyRevocationError::MissingOcspPolicy))?;
        let soft_fail = SoftFailMode::from_legacy_json_name(wire.soft_fail.as_ref())
            .filter(|mode| *mode != SoftFailMode::Unspecified)
            .ok_or_else(|| de::Error::custom(LegacyRevocationError::InvalidLabel))?;
        Ok(Self {
            prefer_ocsp: wire.prefer_ocsp,
            prefer_crl: wire.prefer_crl,
            prefer_statuslist: wire.prefer_statuslist,
            soft_fail,
            now_unix: wire.now_unix,
            ocsp: OcspPolicy::from_projection(ocsp),
        })
    }
}

impl Serialize for RevocationEvidenceMeta {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut wire =
            LegacyRevocationEvidenceMeta::default()
                .with_fetched_at_unix(self.fetched_at_unix)
                .with_source(self.source.legacy_json_name().ok_or_else(|| {
                    serde::ser::Error::custom(LegacyRevocationError::InvalidLabel)
                })?);
        wire.expires_at_unix = self.expires_at_unix;
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RevocationEvidenceMeta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyRevocationEvidenceMeta::deserialize(deserializer)
            .map_err(|_| <D::Error as de::Error>::custom(LegacyRevocationError::InvalidRecord))?;
        let source = RevocationSource::from_legacy_json_name(wire.source.as_ref())
            .filter(|source| *source != RevocationSource::Unspecified)
            .ok_or_else(|| de::Error::custom(LegacyRevocationError::InvalidLabel))?;
        Ok(Self {
            fetched_at_unix: wire.fetched_at_unix,
            expires_at_unix: wire.expires_at_unix,
            source,
        })
    }
}
