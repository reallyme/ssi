// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::RevocationRecordError;
use reallyme_ssi_proto::generated::legacy_revocation::{
    LegacyCompositeRevocationPolicy, LegacyOcspPolicy, LegacyRevocationEvidenceMeta,
};

use crate::model::{
    CompositeRevocationPolicy, OcspPolicy, RevocationEvidenceMeta, RevocationSource, SoftFailMode,
};

impl From<&OcspPolicy> for LegacyOcspPolicy {
    fn from(value: &OcspPolicy) -> Self {
        let mut wire = Self::default()
            .with_require_next_update(value.require_next_update)
            .with_allowed_skew_secs(value.allowed_skew_secs);
        wire.max_age_secs = value.max_age_secs;
        wire
    }
}

impl From<&LegacyOcspPolicy> for OcspPolicy {
    fn from(wire: &LegacyOcspPolicy) -> Self {
        Self {
            require_next_update: wire.require_next_update,
            max_age_secs: wire.max_age_secs,
            allowed_skew_secs: wire.allowed_skew_secs,
        }
    }
}

impl TryFrom<&CompositeRevocationPolicy> for LegacyCompositeRevocationPolicy {
    type Error = RevocationRecordError;

    fn try_from(value: &CompositeRevocationPolicy) -> Result<Self, Self::Error> {
        let mode = value
            .soft_fail
            .legacy_json_name()
            .ok_or(Self::Error::InvalidLabel)?;
        Ok(Self::default()
            .with_prefer_ocsp(value.prefer_ocsp)
            .with_prefer_crl(value.prefer_crl)
            .with_prefer_statuslist(value.prefer_statuslist)
            .with_soft_fail(mode)
            .with_now_unix(value.now_unix)
            .with_ocsp(LegacyOcspPolicy::from(&value.ocsp)))
    }
}

impl TryFrom<&LegacyCompositeRevocationPolicy> for CompositeRevocationPolicy {
    type Error = RevocationRecordError;

    fn try_from(wire: &LegacyCompositeRevocationPolicy) -> Result<Self, Self::Error> {
        let ocsp = wire
            .ocsp
            .as_option()
            .ok_or(Self::Error::MissingOcspPolicy)?;
        let soft_fail = SoftFailMode::from_legacy_json_name(wire.soft_fail.as_ref())
            .filter(|mode| *mode != SoftFailMode::Unspecified)
            .ok_or(Self::Error::InvalidLabel)?;
        Ok(Self {
            prefer_ocsp: wire.prefer_ocsp,
            prefer_crl: wire.prefer_crl,
            prefer_statuslist: wire.prefer_statuslist,
            soft_fail,
            now_unix: wire.now_unix,
            ocsp: OcspPolicy::from(ocsp),
        })
    }
}

impl TryFrom<&RevocationEvidenceMeta> for LegacyRevocationEvidenceMeta {
    type Error = RevocationRecordError;

    fn try_from(value: &RevocationEvidenceMeta) -> Result<Self, Self::Error> {
        let source = value
            .source
            .legacy_json_name()
            .ok_or(Self::Error::InvalidLabel)?;
        let mut wire = Self::default()
            .with_fetched_at_unix(value.fetched_at_unix)
            .with_source(source);
        wire.expires_at_unix = value.expires_at_unix;
        Ok(wire)
    }
}

impl TryFrom<&LegacyRevocationEvidenceMeta> for RevocationEvidenceMeta {
    type Error = RevocationRecordError;

    fn try_from(wire: &LegacyRevocationEvidenceMeta) -> Result<Self, Self::Error> {
        let source = RevocationSource::from_legacy_json_name(wire.source.as_ref())
            .filter(|source| *source != RevocationSource::Unspecified)
            .ok_or(Self::Error::InvalidLabel)?;
        Ok(Self {
            fetched_at_unix: wire.fetched_at_unix,
            expires_at_unix: wire.expires_at_unix,
            source,
        })
    }
}

// Discard parser diagnostics at the input boundary so they cannot echo fields.
impl TryFrom<&str> for CompositeRevocationPolicy {
    type Error = RevocationRecordError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyCompositeRevocationPolicy = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| Self::Error::InvalidRecord)?;
        Self::try_from(&wire)
    }
}

impl TryFrom<&str> for RevocationEvidenceMeta {
    type Error = RevocationRecordError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyRevocationEvidenceMeta = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| Self::Error::InvalidRecord)?;
        Self::try_from(&wire)
    }
}

impl TryFrom<&str> for OcspPolicy {
    type Error = RevocationRecordError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        let wire: LegacyOcspPolicy = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| Self::Error::InvalidRecord)?;
        Ok(Self::from(&wire))
    }
}
