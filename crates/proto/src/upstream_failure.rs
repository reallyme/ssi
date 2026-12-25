// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Allocation-free ownership of an upstream failure and its SSI interpretation.

use buffa::Enumeration;
use thiserror::Error;

use crate::generated::proto::reallyme::identity::common::v1::{
    IdentityStackError, IdentityStackErrorDomain,
};
use crate::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use crate::stack_error::reason_code_from_i32;
pub use reallyme_codec_proto::generated::proto::reallyme::codec::v1::CodecErrorReason;
pub use reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseErrorReason;
pub use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoErrorReason;
pub use reallyme_jose_proto::generated::proto::reallyme::jose::v1::JoseErrorReason;

include!("generated/upstream_failure_domain_api.rs");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OwnerReason {
    Crypto(CryptoErrorReason),
    Jose(JoseErrorReason),
    Cose(CoseErrorReason),
    Codec(CodecErrorReason),
}

include!("generated/upstream_failure_methods_api.rs");

impl UpstreamFailure {
    fn codec_general_cbor_impl(
        reason: reallyme_codec_proto::generated::proto::reallyme::codec::v1::CodecGeneralCborErrorReason,
        context: IdentityCoreErrorReason,
    ) -> Self {
        Self::codec(
            reallyme_codec_proto::CodecWireError::from_general_cbor_reason(reason).reason(),
            context,
        )
    }

    const fn crypto_impl(reason: CryptoErrorReason, context: IdentityCoreErrorReason) -> Self {
        Self {
            reason: OwnerReason::Crypto(reason),
            context,
        }
    }

    const fn jose_impl(reason: JoseErrorReason, context: IdentityCoreErrorReason) -> Self {
        Self {
            reason: OwnerReason::Jose(reason),
            context,
        }
    }

    const fn cose_impl(reason: CoseErrorReason, context: IdentityCoreErrorReason) -> Self {
        Self {
            reason: OwnerReason::Cose(reason),
            context,
        }
    }

    const fn codec_impl(reason: CodecErrorReason, context: IdentityCoreErrorReason) -> Self {
        Self {
            reason: OwnerReason::Codec(reason),
            context,
        }
    }

    const fn with_context_impl(mut self, context: IdentityCoreErrorReason) -> Self {
        self.context = context;
        self
    }

    const fn context_impl(self) -> IdentityCoreErrorReason {
        self.context
    }
}

impl From<UpstreamFailure> for IdentityStackError {
    fn from(failure: UpstreamFailure) -> Self {
        let (domain, code) = match failure.reason {
            OwnerReason::Crypto(reason) => (
                IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_CRYPTO,
                reason.to_i32(),
            ),
            OwnerReason::Jose(reason) => (
                IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_JOSE,
                reason.to_i32(),
            ),
            OwnerReason::Cose(reason) => (
                IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_COSE,
                reason.to_i32(),
            ),
            OwnerReason::Codec(reason) => (
                IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_CODEC,
                reason.to_i32(),
            ),
        };
        // The owner schemas admit non-negative reasons. A future negative value
        // cannot fit the unsigned envelope and must fail closed as unspecified.
        IdentityStackError {
            domain: domain.into(),
            reason_code: reason_code_from_i32(code),
            ..IdentityStackError::default()
        }
    }
}

impl From<UpstreamFailure> for IdentityCoreErrorReason {
    fn from(failure: UpstreamFailure) -> Self {
        failure.context()
    }
}

include!("generated/upstream_failure_providers_api.rs");

impl StackErrorSource for UpstreamFailure {
    fn upstream_failure(&self) -> Option<UpstreamFailure> {
        Some(*self)
    }
}

impl StackErrorSource for reallyme_crypto_proto::error_types::CryptoError {
    fn upstream_failure(&self) -> Option<UpstreamFailure> {
        // Crypto's schema owns its native error too. There is no SSI context
        // until a protocol wrapper deliberately supplies one.
        Some(UpstreamFailure::crypto(
            self.reason(),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_UNSPECIFIED,
        ))
    }
}
