// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_crypto::jwk::Jwk;
use reallyme_jose::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, JwtHeaderValidationOptions,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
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

include!("generated/verify_result_api.rs");

include!("generated/verify_methods_api.rs");

impl SdJwtVerificationOptions<'_> {
    fn new_impl(now_unix: u64) -> Self {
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

include!("generated/verify_models_api.rs");

include!("generated/verify_providers_api.rs");

impl VerifiedSdJwt {
    fn issuer_signed_jwt_impl(&self) -> &str {
        &self.issuer_signed_jwt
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
        &self.disclosures
    }

    fn key_binding_jwt_impl(&self) -> Option<&str> {
        self.key_binding_jwt.as_deref()
    }

    const fn key_binding_payload_impl(&self) -> Option<&LegacyJsonValue> {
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

include!("generated/verify_operations_api.rs");

fn verify_sd_jwt_impl(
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
        &LegacyJsonValue,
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
    .map(JsonOwner::from_generated)
    .map_err(|error| {
        SdJwtEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            SdJwtEnvelopeError::InvalidIssuerJwt.into(),
        ))
    })?;
    if issuer_typ_requires_vct(&issuer_signed_jwt)? {
        crate::credential_types::project_types(&issuer_payload)?;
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
    let Some(media_type) = header.get("typ").and_then(LegacyJsonValue::as_str) else {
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

fn verify_sd_jwt_json_serialization_impl(
    input: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    options: &SdJwtVerificationOptions<'_>,
) -> Result<Vec<VerifiedSdJwt>, SdJwtEnvelopeError> {
    options.validate()?;
    let parsed = parse_sd_jwt_json_serialization(input)?;
    let mut verified = Vec::new();
    verified
        .try_reserve_exact(parsed.entries.len())
        .map_err(|_| SdJwtEnvelopeError::InputTooLarge)?;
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
