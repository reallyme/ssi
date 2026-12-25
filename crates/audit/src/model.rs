// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/model_api.rs");

impl IdentityProofingLevel {
    const fn rank_impl(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::Baseline => 1,
            Self::Extended => 2,
            Self::High => 3,
        }
    }
}

// QEAA metadata contains organization identifiers, evidence references, key
// identifiers, and certificate material. A single deliberately uniform Debug
// policy prevents a newly added field from being exposed accidentally.
macro_rules! impl_redacted_debug {
    ($($type_name:ty),+ $(,)?) => {
        $(
            impl core::fmt::Debug for $type_name {
                fn fmt(
                    &self,
                    formatter: &mut core::fmt::Formatter<'_>,
                ) -> core::fmt::Result {
                    formatter
                        .debug_struct(stringify!($type_name))
                        .field("contents", &"<redacted>")
                        .finish()
                }
            }
        )+
    };
}

impl_redacted_debug!(
    QeaaCompliance,
    QtspInfo,
    QeaaPolicies,
    IssuerCredential,
    KeyManagement,
    IdentityProofing,
    AuditInfo,
    RevocationPolicy,
);

impl QeaaMetadataPolicy {
    const fn strict_impl(now_unix: u64) -> Self {
        Self {
            now_unix,
            min_identity_proofing_level: IdentityProofingLevel::High,
            max_status_age_seconds: DEFAULT_MAX_STATUS_AGE_SECONDS,
            require_current_audit_period: true,
        }
    }
}
