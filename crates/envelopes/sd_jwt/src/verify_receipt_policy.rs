// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded policies for issuance-time and presentation-time SD-JWT validation.

use reallyme_crypto::jwk::Jwk;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

use crate::{SdJwtEnvelopeError, SdJwtProcessingPolicy};

include!("generated/verify_receipt_policy_providers_api.rs");

include!("generated/verify_receipt_policy_symbols_api.rs");
pub(super) const MAX_RECEIPT_CLOCK_SKEW_SECONDS: u64 = 300;
pub(super) const MAX_RECEIPT_AGE_SECONDS: u64 = 86_400;
const DEFAULT_ISSUER_TYP_VALUES: &[&str] = &["dc+sd-jwt", "vc+sd-jwt"];

include!("generated/verify_receipt_policy_domain_api.rs");

include!("generated/verify_receipt_policy_methods_api.rs");

impl<'a> SdJwtReceiptVerificationPolicy<'a> {
    fn new_impl(
        expected_issuer: &'a str,
        expected_vct: &'a str,
        expected_holder_jwk: &'a Jwk,
        expected_holder_public_key: &'a [u8],
        now_unix: u64,
        maximum_age_seconds: u64,
    ) -> Self {
        Self {
            expected_issuer,
            expected_vct,
            expected_holder_jwk,
            expected_holder_public_key,
            now_unix,
            maximum_age_seconds,
            clock_skew_seconds: 60,
            issuer_allow_missing_typ: false,
            issuer_allow_embedded_key_header: false,
            issuer_accepted_typ_values: DEFAULT_ISSUER_TYP_VALUES,
            processing_policy: SdJwtProcessingPolicy::default(),
            status_verifier: None,
            require_status: false,
            require_exp: false,
        }
    }
}

impl<'a> SdJwtCredentialVerificationPolicy<'a> {
    fn new_impl(
        expected_issuer: &'a str,
        expected_vct: &'a str,
        expected_holder_jwk: &'a Jwk,
        expected_holder_public_key: &'a [u8],
        now_unix: u64,
    ) -> Self {
        Self {
            expected_issuer,
            expected_vct,
            expected_holder_jwk,
            expected_holder_public_key,
            now_unix,
            clock_skew_seconds: 60,
            issuer_allow_missing_typ: false,
            x5c_allow_missing_issuer_claim: false,
            issuer_allow_embedded_key_header: false,
            issuer_accepted_typ_values: DEFAULT_ISSUER_TYP_VALUES,
            processing_policy: SdJwtProcessingPolicy::default(),
            status_verifier: None,
            require_status: false,
            require_exp: false,
        }
    }
}

include!("generated/verify_receipt_policy_contracts_api.rs");

impl<'a> From<&SdJwtReceiptVerificationPolicy<'a>> for BoundCredentialVerificationPolicy<'a> {
    fn from(policy: &SdJwtReceiptVerificationPolicy<'a>) -> Self {
        Self {
            expected_issuer: policy.expected_issuer,
            expected_vct: policy.expected_vct,
            expected_holder_jwk: policy.expected_holder_jwk,
            expected_holder_public_key: policy.expected_holder_public_key,
            now_unix: policy.now_unix,
            maximum_age_seconds: Some(policy.maximum_age_seconds),
            clock_skew_seconds: policy.clock_skew_seconds,
            issuer_allow_missing_typ: policy.issuer_allow_missing_typ,
            x5c_allow_missing_issuer_claim: false,
            issuer_allow_embedded_key_header: policy.issuer_allow_embedded_key_header,
            issuer_accepted_typ_values: policy.issuer_accepted_typ_values,
            processing_policy: policy.processing_policy,
            status_verifier: policy.status_verifier,
            require_status: policy.require_status,
            require_exp: policy.require_exp,
        }
    }
}

impl<'a> From<&SdJwtCredentialVerificationPolicy<'a>> for BoundCredentialVerificationPolicy<'a> {
    fn from(policy: &SdJwtCredentialVerificationPolicy<'a>) -> Self {
        Self {
            expected_issuer: policy.expected_issuer,
            expected_vct: policy.expected_vct,
            expected_holder_jwk: policy.expected_holder_jwk,
            expected_holder_public_key: policy.expected_holder_public_key,
            now_unix: policy.now_unix,
            maximum_age_seconds: None,
            clock_skew_seconds: policy.clock_skew_seconds,
            issuer_allow_missing_typ: policy.issuer_allow_missing_typ,
            x5c_allow_missing_issuer_claim: policy.x5c_allow_missing_issuer_claim,
            issuer_allow_embedded_key_header: policy.issuer_allow_embedded_key_header,
            issuer_accepted_typ_values: policy.issuer_accepted_typ_values,
            processing_policy: policy.processing_policy,
            status_verifier: policy.status_verifier,
            require_status: policy.require_status,
            require_exp: policy.require_exp,
        }
    }
}
