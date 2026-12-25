// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_trust_x509::X509Certificate;
use time::OffsetDateTime;

use crate::{RevocationPolicyError, StatusCheckError};

include!("generated/model_symbols_api.rs");

/// Schema-owned revocation value set.
pub use reallyme_ssi_proto::generated::legacy_revocation::SoftFailMode;

include!("generated/model_models_api.rs");

impl Default for OcspPolicy {
    fn default() -> Self {
        Self {
            require_next_update: false,
            // RFC 6960 Section 4.2.2.1 permits nextUpdate to be absent, but a
            // relying party still needs a local freshness ceiling to prevent
            // indefinite replay of an otherwise valid response.
            max_age_secs: Some(DEFAULT_MAX_OCSP_AGE_SECS),
            allowed_skew_secs: DEFAULT_OCSP_ALLOWED_SKEW_SECS,
        }
    }
}

include!("generated/model_methods_api.rs");

impl CompositeRevocationPolicy {
    fn fallback_impl(now: OffsetDateTime) -> Result<Self, RevocationPolicyError> {
        Ok(Self {
            prefer_ocsp: true,
            prefer_crl: true,
            prefer_statuslist: true,
            soft_fail: SoftFailMode::Fallback,
            now_unix: u64::try_from(now.unix_timestamp())
                .map_err(|_| RevocationPolicyError::InvalidEvaluationTime)?,
            ocsp: OcspPolicy::default(),
        })
    }
}

/// Schema-owned revocation value set.
pub use reallyme_ssi_proto::generated::legacy_revocation::RevocationSource;

include!("generated/model_providers_api.rs");
