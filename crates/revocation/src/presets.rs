// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use time::OffsetDateTime;

use crate::model::DEFAULT_OCSP_ALLOWED_SKEW_SECS;
use crate::{CompositeRevocationPolicy, OcspPolicy, RevocationPolicyError, SoftFailMode};

const EU_QTSP_OCSP_MAX_AGE_SECONDS: u64 = 6 * 60 * 60;

include!("generated/presets_operations_api.rs");

fn eu_qtsp_x509_impl(
    now: OffsetDateTime,
) -> Result<CompositeRevocationPolicy, RevocationPolicyError> {
    Ok(CompositeRevocationPolicy {
        prefer_ocsp: true,
        prefer_crl: true,
        prefer_statuslist: false,
        soft_fail: SoftFailMode::FallbackOnUnavailable,
        now_unix: unix_seconds(now)?,
        ocsp: OcspPolicy {
            require_next_update: true,
            max_age_secs: Some(EU_QTSP_OCSP_MAX_AGE_SECONDS),
            allowed_skew_secs: DEFAULT_OCSP_ALLOWED_SKEW_SECS,
        },
    })
}

fn vc_statuslist_impl(
    now: OffsetDateTime,
) -> Result<CompositeRevocationPolicy, RevocationPolicyError> {
    Ok(CompositeRevocationPolicy {
        prefer_ocsp: false,
        prefer_crl: false,
        prefer_statuslist: true,
        soft_fail: SoftFailMode::Strict,
        now_unix: unix_seconds(now)?,
        ocsp: OcspPolicy::default(),
    })
}

fn hybrid_fallback_impl(
    now: OffsetDateTime,
) -> Result<CompositeRevocationPolicy, RevocationPolicyError> {
    CompositeRevocationPolicy::fallback(now)
}

fn unix_seconds(now: OffsetDateTime) -> Result<u64, RevocationPolicyError> {
    u64::try_from(now.unix_timestamp()).map_err(|_| RevocationPolicyError::InvalidEvaluationTime)
}
