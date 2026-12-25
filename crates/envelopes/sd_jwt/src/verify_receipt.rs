// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Issuance-receipt verification for holder-bound SD-JWT credentials.

use core::fmt;

use crate::signing_jwk::{public_key_bytes, read_confirmation_key};
use reallyme_crypto::jwk::Jwk;
use reallyme_jose::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, JwtHeaderValidationOptions,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::authenticated_disclosures::{
    AuthenticatedDisclosurePaths, AuthenticatedSdJwtDisclosure,
};
use crate::present::resolve_sd_jwt_payload;
use crate::sensitive::{zeroize_json_value, zeroize_strings, JsonOwner};
use crate::verify_receipt_policy::{
    BoundCredentialVerificationPolicy, MAX_RECEIPT_AGE_SECONDS, MAX_RECEIPT_CLOCK_SKEW_SECONDS,
};
use crate::{
    parse_sd_jwt_or_kb_compact, SdJwtCredentialVerificationPolicy, SdJwtEnvelopeError,
    SdJwtOrKbCompact, SdJwtReceiptVerificationPolicy, MAX_SD_JWT_EXPECTED_CLAIM_BYTES,
};

mod read_issuer_x5c;
mod verify_x5c;
pub use read_issuer_x5c::parse_sd_jwt_issuer_x5c;
pub use verify_x5c::{
    verify_sd_jwt_credential_with_x5c, verify_sd_jwt_credential_with_x5c_jwk,
    verify_sd_jwt_receipt_with_x5c, verify_sd_jwt_receipt_with_x5c_jwk,
};

include!("generated/verify_receipt_models_api.rs");

include!("generated/verify_receipt_methods_api.rs");

impl ValidatedSdJwtHolderBinding {
    fn public_key_impl(&self) -> &[u8] {
        self.public_key.as_slice()
    }
}

impl fmt::Debug for ValidatedSdJwtHolderBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ValidatedSdJwtHolderBinding([REDACTED])")
    }
}

include!("generated/verify_receipt_providers_api.rs");

impl VerifiedSdJwtCredential {
    fn issuer_signed_jwt_impl(&self) -> &str {
        self.issuer_signed_jwt.as_str()
    }

    const fn issuer_payload_impl(&self) -> &LegacyJsonValue {
        &self.issuer_payload
    }

    const fn resolved_payload_impl(&self) -> &LegacyJsonValue {
        &self.resolved_payload
    }

    fn authenticated_disclosures_impl(
        &self,
    ) -> impl Iterator<Item = AuthenticatedSdJwtDisclosure<'_>> + '_ {
        self.disclosure_paths.iter(&self.resolved_payload)
    }

    fn disclosures_impl(&self) -> &[String] {
        self.disclosures.as_slice()
    }

    const fn holder_binding_impl(&self) -> &ValidatedSdJwtHolderBinding {
        &self.holder_binding
    }
}

impl fmt::Debug for VerifiedSdJwtCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedSdJwtCredential([REDACTED])")
    }
}

impl Zeroize for VerifiedSdJwtCredential {
    fn zeroize(&mut self) {
        self.issuer_signed_jwt.zeroize();
        zeroize_json_value(&mut self.issuer_payload);
        zeroize_json_value(&mut self.resolved_payload);
        self.disclosure_paths.zeroize();
        zeroize_strings(&mut self.disclosures);
        self.holder_binding.public_key.zeroize();
    }
}

impl Drop for VerifiedSdJwtCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedSdJwtCredential {}

include!("generated/verify_receipt_symbols_api.rs");

include!("generated/verify_receipt_operations_api.rs");

fn verify_sd_jwt_receipt_impl(
    compact: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    policy: &SdJwtReceiptVerificationPolicy<'_>,
) -> Result<VerifiedSdJwtReceipt, SdJwtEnvelopeError> {
    let policy = BoundCredentialVerificationPolicy::from(policy);
    verify_bound_sd_jwt_credential(compact, issuer_jwk, issuer_public_key, &policy)
}

fn verify_sd_jwt_credential_impl(
    compact: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    policy: &SdJwtCredentialVerificationPolicy<'_>,
) -> Result<VerifiedSdJwtCredential, SdJwtEnvelopeError> {
    let mut policy = BoundCredentialVerificationPolicy::from(policy);
    // An absent `iss` is admissible only when an authenticated x5c leaf
    // certificate conveys the issuer identity. A caller-supplied raw key does
    // not establish that certificate identity, so the generic entry point
    // always retains the stricter issuer-claim requirement.
    policy.x5c_allow_missing_issuer_claim = false;
    verify_bound_sd_jwt_credential(compact, issuer_jwk, issuer_public_key, &policy)
}

fn verify_bound_sd_jwt_credential(
    compact: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    policy: &BoundCredentialVerificationPolicy<'_>,
) -> Result<VerifiedSdJwtCredential, SdJwtEnvelopeError> {
    validate_policy(policy)?;
    let parsed = parse_sd_jwt_or_kb_compact(compact)?;
    let mut compact = match parsed {
        SdJwtOrKbCompact::SdJwt(compact) => compact,
        SdJwtOrKbCompact::SdJwtWithKb(_) => {
            return Err(SdJwtEnvelopeError::UnexpectedReceiptKeyBindingJwt);
        }
    };
    let mut issuer_signed_jwt = Zeroizing::new(core::mem::take(&mut compact.issuer_signed_jwt));
    let mut disclosures = Zeroizing::new(core::mem::take(&mut compact.disclosures));
    let mut issuer_payload: JsonOwner = decode_verify_jwt_signature_only_with_header_validation(
        &issuer_signed_jwt,
        issuer_jwk,
        issuer_public_key,
        &JwtHeaderValidationOptions::new(
            policy.issuer_allow_missing_typ,
            policy.issuer_allow_embedded_key_header,
            policy.issuer_accepted_typ_values,
        ),
    )
    .map(JsonOwner::from_generated)
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            SdJwtEnvelopeError::InvalidIssuerJwt.into(),
        ))
    })?;
    let holder_binding = validate_holder_binding(&issuer_payload, policy)?;
    let mut resolved =
        resolve_sd_jwt_payload(&issuer_payload, &disclosures, policy.processing_policy)?;
    validate_credential_claims(&issuer_payload, &resolved.payload, policy)?;

    Ok(VerifiedSdJwtCredential {
        issuer_signed_jwt: core::mem::take(&mut *issuer_signed_jwt),
        issuer_payload: issuer_payload.take(),
        resolved_payload: resolved.payload.take(),
        disclosure_paths: resolved.disclosure_paths,
        disclosures: core::mem::take(&mut *disclosures),
        holder_binding,
    })
}

fn validate_policy(
    policy: &BoundCredentialVerificationPolicy<'_>,
) -> Result<(), SdJwtEnvelopeError> {
    if policy.expected_issuer.trim().is_empty()
        || policy.expected_issuer.len() > MAX_SD_JWT_EXPECTED_CLAIM_BYTES
        || policy.expected_vct.trim().is_empty()
        || policy.expected_vct.len() > MAX_SD_JWT_EXPECTED_CLAIM_BYTES
        || policy.now_unix == 0
        || policy
            .maximum_age_seconds
            .is_some_and(|value| value == 0 || value > MAX_RECEIPT_AGE_SECONDS)
        || policy.clock_skew_seconds > MAX_RECEIPT_CLOCK_SKEW_SECONDS
        || policy.issuer_accepted_typ_values.is_empty()
        || (policy.require_status && policy.status_verifier.is_none())
    {
        return Err(SdJwtEnvelopeError::InvalidReceiptPolicy);
    }
    Ok(())
}

fn validate_credential_claims(
    issuer_payload: &LegacyJsonValue,
    resolved_payload: &LegacyJsonValue,
    policy: &BoundCredentialVerificationPolicy<'_>,
) -> Result<(), SdJwtEnvelopeError> {
    let issuer_object = issuer_payload
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let resolved_object = resolved_payload
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let issuer_matches = match issuer_object.get("iss") {
        Some(value) => value.as_str() == Some(policy.expected_issuer),
        None => policy.x5c_allow_missing_issuer_claim,
    };
    if !issuer_matches
        || issuer_object.get("vct").and_then(LegacyJsonValue::as_str) != Some(policy.expected_vct)
    {
        return Err(SdJwtEnvelopeError::ReceiptClaimMismatch);
    }
    // SD-JWT VC permits `iat` to be selectively disclosed. Validate the
    // authenticated resolved value, while the remaining registered profile
    // claims are required by that profile to stay in the issuer payload.
    let issued_at = optional_numeric_date(resolved_object.get("iat"))?;
    let not_before = optional_numeric_date(issuer_object.get("nbf"))?;
    let expires_at = optional_numeric_date(issuer_object.get("exp"))?;
    if policy.require_exp && expires_at.is_none() {
        return Err(SdJwtEnvelopeError::InvalidReceiptTemporalClaim);
    }
    if matches!((issued_at, expires_at), (Some(start), Some(end)) if end <= start)
        || matches!((not_before, expires_at), (Some(start), Some(end)) if start >= end)
    {
        return Err(SdJwtEnvelopeError::InvalidReceiptTemporalClaim);
    }
    let latest_issued_at = policy
        .now_unix
        .checked_add(policy.clock_skew_seconds)
        .ok_or(SdJwtEnvelopeError::InvalidReceiptTemporalClaim)?;
    // A scheduled credential can set iat and nbf to the same instant.
    // Report the authenticated validity interval before checking age or
    // consulting a status provider for an unusable credential.
    if not_before.is_some_and(|value| value > latest_issued_at) {
        return Err(SdJwtEnvelopeError::CredentialNotYetValid);
    }
    if expires_at
        .is_some_and(|value| policy.now_unix.saturating_sub(policy.clock_skew_seconds) >= value)
    {
        return Err(SdJwtEnvelopeError::ReceiptExpired);
    }
    match (issued_at, policy.maximum_age_seconds) {
        (Some(value), _) if value > latest_issued_at => {
            return Err(SdJwtEnvelopeError::InvalidReceiptTemporalClaim);
        }
        (Some(value), Some(maximum_age_seconds)) => {
            let stale_after = value
                .checked_add(maximum_age_seconds)
                .and_then(|candidate| candidate.checked_add(policy.clock_skew_seconds))
                .ok_or(SdJwtEnvelopeError::InvalidReceiptTemporalClaim)?;
            if stale_after < policy.now_unix {
                return Err(SdJwtEnvelopeError::InvalidReceiptTemporalClaim);
            }
        }
        (None, Some(_)) => return Err(SdJwtEnvelopeError::InvalidReceiptTemporalClaim),
        (Some(_), None) | (None, None) => {}
    }
    match (issuer_object.get("status"), policy.status_verifier) {
        (Some(status), Some(verifier)) => verifier.verify_status(status, policy.now_unix)?,
        (Some(_), None) | (None, _) if policy.require_status => {
            return Err(SdJwtEnvelopeError::CredentialStatusNotVerified);
        }
        (Some(_), None) => return Err(SdJwtEnvelopeError::CredentialStatusNotVerified),
        (None, _) => {}
    }
    Ok(())
}

fn optional_numeric_date(
    value: Option<&LegacyJsonValue>,
) -> Result<Option<u64>, SdJwtEnvelopeError> {
    value
        .map(|value| {
            value
                .as_u64()
                .ok_or(SdJwtEnvelopeError::InvalidReceiptTemporalClaim)
        })
        .transpose()
}

fn same_jwk_key_profile(left: &Jwk, right: &Jwk) -> bool {
    match (left, right) {
        (Jwk::Ec(left), Jwk::Ec(right)) => left.kty == right.kty && left.crv == right.crv,
        (Jwk::Okp(left), Jwk::Okp(right)) => left.kty == right.kty && left.crv == right.crv,
        (Jwk::Akp(left), Jwk::Akp(right)) => left.kty == right.kty && left.alg == right.alg,
        _ => false,
    }
}

fn validate_holder_binding(
    payload: &LegacyJsonValue,
    policy: &BoundCredentialVerificationPolicy<'_>,
) -> Result<ValidatedSdJwtHolderBinding, SdJwtEnvelopeError> {
    let confirmation = payload
        .get("cnf")
        .and_then(LegacyJsonValue::as_object)
        .ok_or(SdJwtEnvelopeError::MissingReceiptHolderBinding)?;
    if confirmation.len() != 1 {
        return Err(SdJwtEnvelopeError::InvalidReceiptHolderBinding);
    }
    let confirmation_jwk = read_confirmation_key(
        confirmation
            .get("jwk")
            .ok_or(SdJwtEnvelopeError::MissingReceiptHolderBinding)?,
        SdJwtEnvelopeError::InvalidReceiptHolderBinding,
    )?;
    let confirmation_public_key = public_key_bytes(
        confirmation_jwk.as_jwk(),
        SdJwtEnvelopeError::InvalidReceiptHolderBinding,
    )?;
    let expected_jwk_public_key = public_key_bytes(
        policy.expected_holder_jwk,
        SdJwtEnvelopeError::InvalidReceiptPolicy,
    )?;
    if !same_jwk_key_profile(confirmation_jwk.as_jwk(), policy.expected_holder_jwk)
        || !reallyme_crypto::operations::constant_time::equal(
            &confirmation_public_key,
            policy.expected_holder_public_key,
        )
        || !reallyme_crypto::operations::constant_time::equal(
            &expected_jwk_public_key,
            policy.expected_holder_public_key,
        )
    {
        return Err(SdJwtEnvelopeError::ReceiptHolderBindingMismatch);
    }
    Ok(ValidatedSdJwtHolderBinding {
        public_key: confirmation_public_key,
    })
}
