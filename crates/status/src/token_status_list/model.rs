// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[path = "model_json.rs"]
mod json;

include!("generated/model_symbols_api.rs");

include!("generated/model_boundary_api.rs");

include!("generated/model_models_api.rs");

impl Default for TokenStatusListFreshnessPolicy {
    fn default() -> Self {
        Self {
            max_age_secs: DEFAULT_TOKEN_STATUS_LIST_MAX_AGE_SECS,
        }
    }
}

include!("generated/model_domain_api.rs");

impl TokenStatusBits {
    pub(crate) const fn width(self) -> u8 {
        self as u8
    }

    pub(crate) const fn from_width(width: u8) -> Option<Self> {
        match width {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            4 => Some(Self::Four),
            8 => Some(Self::Eight),
            _ => None,
        }
    }

    pub(crate) const fn maximum_value(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 3,
            Self::Four => 15,
            Self::Eight => u8::MAX,
        }
    }
}

include!("generated/model_result_api.rs");

include!("generated/model_methods_api.rs");

impl VerifiedTokenStatusList {
    const fn claims_impl(&self) -> &TokenStatusListClaims {
        &self.claims
    }

    fn packed_statuses_impl(&self) -> &[u8] {
        &self.packed_statuses
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for TokenStatusListError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput(..)
            | Self::Encoding
            | Self::Authentication
            | Self::Expired
            | Self::Stale
            | Self::RetrievalUnavailable
            | Self::NotYetValid
            | Self::SubjectMismatch
            | Self::InvalidCertificateChain
            | Self::CertificatePathRejected
            | Self::InvalidCertificateKey => None,
        }
    }
}

impl TokenStatusListError {
    fn from_component_impl(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(context))),
            None => context,
        }
    }
}

impl From<TokenStatusListError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: TokenStatusListError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}

use reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits as WireBits;

impl From<TokenStatusBits> for WireBits {
    fn from(value: TokenStatusBits) -> Self {
        match value {
            TokenStatusBits::One => Self::TOKEN_STATUS_BITS_ONE,
            TokenStatusBits::Two => Self::TOKEN_STATUS_BITS_TWO,
            TokenStatusBits::Four => Self::TOKEN_STATUS_BITS_FOUR,
            TokenStatusBits::Eight => Self::TOKEN_STATUS_BITS_EIGHT,
        }
    }
}

impl TryFrom<WireBits> for TokenStatusBits {
    type Error = TokenStatusListError;

    fn try_from(value: WireBits) -> Result<Self, Self::Error> {
        match value {
            WireBits::TOKEN_STATUS_BITS_ONE => Ok(Self::One),
            WireBits::TOKEN_STATUS_BITS_TWO => Ok(Self::Two),
            WireBits::TOKEN_STATUS_BITS_FOUR => Ok(Self::Four),
            WireBits::TOKEN_STATUS_BITS_EIGHT => Ok(Self::Eight),
            _ => Err(Self::Error::InvalidInput(
                TokenStatusListInvalidReason::InvalidBits,
            )),
        }
    }
}

// Serde structs accept positional arrays. These protocol boundaries require
// an object and leave complete syntax validation to the JSON decoder.
pub(super) fn starts_with_json_object(input: &[u8]) -> bool {
    input.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
}
