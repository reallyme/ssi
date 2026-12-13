// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_crypto::jwk::Jwk;
use reallyme_jose::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, JwtHeaderValidationOptions,
};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::authenticated_disclosures::{
    AuthenticatedDisclosurePaths, AuthenticatedSdJwtDisclosure, ResolvedSdJwtPayload,
};
use crate::holder_binding::{
    hash_algorithm_from_payload, validate_key_binding_confirmation, verify_key_binding_jwt,
    KeyBindingVerificationOptions,
};
use crate::present::resolve_sd_jwt_payload;
use crate::sensitive::{zeroize_json_value, zeroize_strings, JsonOwner};
use crate::validate_temporal_claims::{
    validate_credential_temporal_claims, DEFAULT_SD_JWT_CLOCK_SKEW_SECONDS,
    MAX_SD_JWT_CLOCK_SKEW_SECONDS,
};
use crate::{
    parse_sd_jwt_json_serialization, parse_sd_jwt_or_kb_compact, SdJwtEnvelopeError,
    SdJwtOrKbCompact, SdJwtProcessingPolicy,
};

const DEFAULT_ISSUER_TYP_VALUES: &[&str] = &["dc+sd-jwt"];

#[cfg(kani)]
mod proof_tests;
#[cfg(test)]
mod queue_parity_tests;

/// Policy and transaction context for SD-JWT verification.
#[derive(Debug, Clone, Copy)]
pub struct SdJwtVerificationOptions<'a> {
    /// Whether an otherwise valid issuer JWT may omit its protected `typ` value.
    pub issuer_allow_missing_typ: bool,
    /// Permit an authenticated embedded `jwk` or `x5c` header while still
    /// verifying exclusively with the caller-supplied issuer key material.
    pub issuer_allow_embedded_key_header: bool,
    /// Accepted protected `typ` values for the issuer-signed JWT.
    pub issuer_accepted_typ_values: &'a [&'a str],
    /// Resource limits applied while resolving recursive disclosures.
    pub processing_policy: SdJwtProcessingPolicy,
    /// Whether verification requires a valid holder key-binding JWT.
    pub require_key_binding: bool,
    /// Expected holder key and transaction binding used to verify a key-binding JWT.
    pub key_binding: Option<KeyBindingVerificationOptions<'a>>,
    /// Verifier clock as Unix seconds. Required; zero is rejected so an
    /// unset clock can never disable `exp`, `nbf`, or `iat` validation.
    pub now_unix: u64,
    /// Symmetric leeway for credential temporal claims, bounded by
    /// [`MAX_SD_JWT_CLOCK_SKEW_SECONDS`].
    pub clock_skew_seconds: u64,
    /// Require an issuer-signed expiration time.
    pub require_exp: bool,
}

impl SdJwtVerificationOptions<'_> {
    /// Construct strict verification options evaluated at `now_unix`.
    #[must_use]
    pub fn new(now_unix: u64) -> Self {
        SdJwtVerificationOptions {
            issuer_allow_missing_typ: false,
            issuer_allow_embedded_key_header: false,
            issuer_accepted_typ_values: DEFAULT_ISSUER_TYP_VALUES,
            processing_policy: SdJwtProcessingPolicy::default(),
            require_key_binding: false,
            key_binding: None,
            now_unix,
            clock_skew_seconds: DEFAULT_SD_JWT_CLOCK_SKEW_SECONDS,
            require_exp: false,
        }
    }

    fn validate(&self) -> Result<(), SdJwtEnvelopeError> {
        if self.now_unix == 0
            || self.clock_skew_seconds > MAX_SD_JWT_CLOCK_SKEW_SECONDS
            || self.issuer_accepted_typ_values.is_empty()
        {
            return Err(SdJwtEnvelopeError::InvalidVerificationPolicy);
        }
        if let Some(key_binding) = &self.key_binding {
            key_binding.validate()?;
        }
        Ok(())
    }
}

/// Verified issuer payload, resolved claims, and optional holder binding.
#[derive(PartialEq)]
pub struct VerifiedSdJwt {
    /// Compact issuer-signed JWT whose signature authenticates the SD-JWT payload.
    issuer_signed_jwt: String,
    /// Authenticated claims decoded from the issuer-signed JWT.
    issuer_payload: Value,
    /// Claims reconstructed after applying every validated disclosure.
    resolved_payload: Value,
    /// Exact locations of the digest-authenticated disclosures in that payload.
    disclosure_paths: AuthenticatedDisclosurePaths,
    /// Encoded disclosures carried by this SD-JWT value.
    disclosures: Vec<String>,
    /// Compact key-binding JWT that binds the presentation to its audience and nonce.
    key_binding_jwt: Option<String>,
    /// Optional key binding payload.
    key_binding_payload: Option<Value>,
}

impl VerifiedSdJwt {
    /// Borrow the authenticated compact issuer JWT.
    #[must_use]
    pub fn issuer_signed_jwt(&self) -> &str {
        &self.issuer_signed_jwt
    }

    /// Borrow the authenticated issuer payload.
    #[must_use]
    pub const fn issuer_payload(&self) -> &Value {
        &self.issuer_payload
    }

    /// Borrow the disclosure-resolved payload.
    #[must_use]
    pub const fn resolved_payload(&self) -> &Value {
        &self.resolved_payload
    }

    /// Borrow the exact processed paths and values of matched disclosures.
    ///
    /// Each supplied and matched digest has one entry. A disclosed container
    /// includes all of its visible descendants. A nested digest also has its
    /// own entry. Plain issuer claims and unmatched digests have no entries.
    pub fn authenticated_disclosures(
        &self,
    ) -> impl Iterator<Item = AuthenticatedSdJwtDisclosure<'_>> + '_ {
        self.disclosure_paths.iter(&self.resolved_payload)
    }

    /// Borrow the authenticated encoded disclosures.
    #[must_use]
    pub fn disclosures(&self) -> &[String] {
        &self.disclosures
    }

    /// Borrow the authenticated key-binding JWT, when present.
    #[must_use]
    pub fn key_binding_jwt(&self) -> Option<&str> {
        self.key_binding_jwt.as_deref()
    }

    /// Borrow the authenticated key-binding payload, when present.
    #[must_use]
    pub const fn key_binding_payload(&self) -> Option<&Value> {
        self.key_binding_payload.as_ref()
    }
}

impl fmt::Debug for VerifiedSdJwt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedSdJwt([REDACTED])")
    }
}

impl Zeroize for VerifiedSdJwt {
    fn zeroize(&mut self) {
        self.issuer_signed_jwt.zeroize();
        zeroize_json_value(&mut self.issuer_payload);
        zeroize_json_value(&mut self.resolved_payload);
        self.disclosure_paths.zeroize();
        zeroize_strings(&mut self.disclosures);
        if let Some(value) = &mut self.key_binding_jwt {
            value.zeroize();
        }
        self.key_binding_jwt = None;
        if let Some(value) = &mut self.key_binding_payload {
            zeroize_json_value(value);
        }
        self.key_binding_payload = None;
    }
}

impl Drop for VerifiedSdJwt {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedSdJwt {}

/// Verifies an SD-JWT and returns a typed failure for any rejected check.
pub fn verify_sd_jwt(
    compact: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    options: &SdJwtVerificationOptions<'_>,
) -> Result<VerifiedSdJwt, SdJwtEnvelopeError> {
    verify_sd_jwt_with(
        compact,
        issuer_jwk,
        issuer_public_key,
        options,
        resolve_sd_jwt_payload,
    )
}

fn verify_sd_jwt_with(
    compact: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    options: &SdJwtVerificationOptions<'_>,
    resolve: impl FnOnce(
        &Value,
        &[String],
        SdJwtProcessingPolicy,
    ) -> Result<ResolvedSdJwtPayload, SdJwtEnvelopeError>,
) -> Result<VerifiedSdJwt, SdJwtEnvelopeError> {
    options.validate()?;
    let parsed = parse_sd_jwt_or_kb_compact(compact)?;
    let (issuer_signed_jwt, disclosures, key_binding_jwt) = match parsed {
        SdJwtOrKbCompact::SdJwt(mut sd_jwt) => (
            core::mem::take(&mut sd_jwt.issuer_signed_jwt),
            core::mem::take(&mut sd_jwt.disclosures),
            None,
        ),
        SdJwtOrKbCompact::SdJwtWithKb(mut sd_jwt) => (
            core::mem::take(&mut sd_jwt.issuer_signed_jwt),
            core::mem::take(&mut sd_jwt.disclosures),
            Some(core::mem::take(&mut sd_jwt.key_binding_jwt)),
        ),
    };

    // The compact owner's fields must not become ordinary locals while
    // signature, disclosure, temporal, or holder-binding checks can still fail.
    let mut issuer_signed_jwt = Zeroizing::new(issuer_signed_jwt);
    let mut disclosures = Zeroizing::new(disclosures);
    let mut key_binding_jwt = Zeroizing::new(key_binding_jwt);

    if options.require_key_binding && key_binding_jwt.is_none() {
        return Err(SdJwtEnvelopeError::InvalidKeyBindingJwt);
    }

    let mut issuer_payload: JsonOwner = decode_verify_jwt_signature_only_with_header_validation(
        &issuer_signed_jwt,
        issuer_jwk,
        issuer_public_key,
        &JwtHeaderValidationOptions::new(
            options.issuer_allow_missing_typ,
            options.issuer_allow_embedded_key_header,
            options.issuer_accepted_typ_values,
        ),
    )
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            SdJwtEnvelopeError::InvalidIssuerJwt.into(),
        ))
    })?;
    if issuer_typ_requires_vct(&issuer_signed_jwt)?
        && !issuer_payload.get("vct").is_some_and(Value::is_string)
    {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    let hash_algorithm = hash_algorithm_from_payload(&issuer_payload)?;

    let issuer_bound = issuer_payload.get("cnf").is_some();
    let binding = select_key_binding(
        issuer_bound,
        options.require_key_binding,
        key_binding_jwt.as_deref(),
        options.key_binding,
    );
    if issuer_bound {
        // Fail closed before processing disclosures if an issuer-bound
        // credential cannot proceed to holder verification.
        binding.as_ref().map_err(|error| *error)?;
    }

    let mut resolved = resolve(&issuer_payload, &disclosures, options.processing_policy)?;
    validate_credential_temporal_claims(
        &issuer_payload,
        &resolved.payload,
        options.now_unix,
        options.clock_skew_seconds,
        options.require_exp,
    )?;

    let mut key_binding_payload = match binding? {
        Some((kb_jwt, kb_options)) => {
            validate_key_binding_confirmation(&issuer_payload, &kb_options)?;
            Some(JsonOwner::new(verify_key_binding_jwt(
                &issuer_signed_jwt,
                &disclosures,
                kb_jwt,
                &kb_options,
                hash_algorithm,
            )?))
        }
        None => None,
    };

    Ok(VerifiedSdJwt {
        issuer_signed_jwt: core::mem::take(&mut *issuer_signed_jwt),
        issuer_payload: issuer_payload.take(),
        resolved_payload: resolved.payload.take(),
        disclosure_paths: resolved.disclosure_paths,
        disclosures: core::mem::take(&mut *disclosures),
        key_binding_jwt: core::mem::take(&mut *key_binding_jwt),
        key_binding_payload: key_binding_payload.as_mut().map(JsonOwner::take),
    })
}

fn select_key_binding<Jwt, Policy>(
    issuer_bound: bool,
    verifier_requires_binding: bool,
    jwt: Option<Jwt>,
    policy: Option<Policy>,
) -> Result<Option<(Jwt, Policy)>, SdJwtEnvelopeError> {
    // The issuer's authenticated confirmation claim and the verifier's
    // policy jointly determine which path is permitted. A presenter cannot
    // manufacture key binding by attaching a KB-JWT to a bearer credential.
    match (issuer_bound, verifier_requires_binding, jwt, policy) {
        (true, true, Some(jwt), Some(policy)) => Ok(Some((jwt, policy))),
        (false, false, None, _) => Ok(None),
        _ => Err(SdJwtEnvelopeError::InvalidKeyBindingJwt),
    }
}

fn issuer_typ_requires_vct(compact_jwt: &str) -> Result<bool, SdJwtEnvelopeError> {
    // This token has already passed JOSE authentication. Reuse JOSE's generated
    // inspection receipt rather than implementing another compact/header decoder.
    let request =
        reallyme_jose::api::contract::JoseJwsInspectRequest::default().with_compact(compact_jwt);
    let inspected = reallyme_jose::jws::inspect_compact_jws(&request).map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            SdJwtEnvelopeError::InvalidIssuerJwt.into(),
        ))
    })?;
    let header = JsonOwner::parse(&inspected.protected_header_json)
        .map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let Some(media_type) = header.get("typ").and_then(Value::as_str) else {
        return Ok(false);
    };
    const APPLICATION_PREFIX: &str = "application/";
    let normalized = media_type
        .get(..APPLICATION_PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(APPLICATION_PREFIX))
        .and_then(|_| media_type.get(APPLICATION_PREFIX.len()..))
        .unwrap_or(media_type);
    Ok(
        normalized.eq_ignore_ascii_case("dc+sd-jwt")
            || normalized.eq_ignore_ascii_case("vc+sd-jwt"),
    )
}

/// Verifies an SD-JWT JSON serialization under the same policy as compact input.
pub fn verify_sd_jwt_json_serialization(
    input: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    options: &SdJwtVerificationOptions<'_>,
) -> Result<Vec<VerifiedSdJwt>, SdJwtEnvelopeError> {
    options.validate()?;
    let parsed = parse_sd_jwt_json_serialization(input)?;
    let mut verified = Vec::with_capacity(parsed.entries.len());
    for entry in parsed.entries {
        let compact = entry.to_compact()?;
        verified.push(verify_sd_jwt(
            &compact,
            issuer_jwk,
            issuer_public_key,
            options,
        )?);
    }

    Ok(verified)
}
