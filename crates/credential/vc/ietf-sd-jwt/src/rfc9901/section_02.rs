// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

const MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS: u64 = 300;
// This is a defense-in-depth ceiling; OpenID4VP deployments should normally
// select a substantially shorter request-scoped freshness window.
const MAX_KB_JWT_AGE_SECONDS: u64 = 86_400;

/// Issues an RFC 9901 SD-JWT with operating-system randomness.
pub fn issue_rfc9901_sd_jwt(
    input: &Rfc9901IssueInput,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
) -> Result<SdJwtArtifact, IetfSdJwtVcError> {
    let mut salt_rng = Rfc9901OsSaltRng;
    issue_rfc9901_sd_jwt_with_rng(input, issuer_jwk, issuer_private_key, &mut salt_rng)
}

/// Issues an RFC 9901 SD-JWT with a deterministic salt stream.
///
/// This entry point exists only for conformance vectors and golden fixtures.
/// It is excluded from normal builds so production callers cannot select the
/// reproducible stream accidentally.
#[cfg(feature = "conformance-vectors")]
pub fn issue_rfc9901_sd_jwt_deterministic(
    input: &Rfc9901IssueInput,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
    salt_seed: u64,
) -> Result<SdJwtArtifact, IetfSdJwtVcError> {
    let mut salt_rng = Rfc9901DeterministicSaltRng::new(salt_seed);
    issue_rfc9901_sd_jwt_with_rng(input, issuer_jwk, issuer_private_key, &mut salt_rng)
}

fn issue_rfc9901_sd_jwt_with_rng(
    input: &Rfc9901IssueInput,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
    salt_rng: &mut dyn Rfc9901SaltRng,
) -> Result<SdJwtArtifact, IetfSdJwtVcError> {
    let user_claims = input
        .user_claims
        .as_object()
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    // Registered claims come only from the typed input fields so a generic
    // user claim can never override issuer, subject, validity, type, or
    // holder binding after they were chosen explicitly.
    if user_claims.keys().any(|key| is_issuer_owned_claim(key)) {
        return Err(IetfSdJwtVcError::ReservedClaimKey);
    }
    if input.strategy == SelectiveDisclosureStrategy::JsonPaths
        && input
            .custom_json_paths
            .iter()
            .any(|path| json_path_targets_registered_claim(path))
    {
        return Err(IetfSdJwtVcError::ReservedClaimKey);
    }
    if input.issuer.trim().is_empty()
        || input.issuer.len() > MAX_SD_JWT_ISSUER_BYTES
        || !json_value_within_limits(&input.user_claims)
        || input.custom_json_paths.len() > MAX_SD_JWT_DISCLOSURES
        || input
            .custom_json_paths
            .iter()
            .any(|path| path.is_empty() || path.len() > MAX_SD_JWT_STRING_BYTES)
    {
        return Err(IetfSdJwtVcError::InvalidInput);
    }

    let mut ctx = TransformCtx {
        strategy: input.strategy,
        json_paths: input.custom_json_paths.iter().map(String::as_str).collect(),
        salt_rng,
        object_decoys: input.decoys.object_decoys,
        array_decoys: input.decoys.array_decoys,
        disclosures: Vec::new(),
        matched_paths: BTreeSet::new(),
    };

    let transformed_claims = transform_value(&input.user_claims, "$", &mut ctx, true)?;
    if input.strategy == SelectiveDisclosureStrategy::JsonPaths
        && (ctx.matched_paths.len() != ctx.json_paths.len()
            || ctx
                .json_paths
                .iter()
                .any(|path| !ctx.matched_paths.contains(*path)))
    {
        return Err(IetfSdJwtVcError::DisclosurePathNotFound);
    }

    let mut payload = crate::guard_json::JsonObjectOwner::new();
    payload.insert("iss".to_string(), Value::String(input.issuer.clone()));

    if let Some(sub) = &input.subject {
        payload.insert("sub".to_string(), Value::String(sub.clone()));
    }
    if let Some(iat) = input.issued_at_unix {
        payload.insert("iat".to_string(), Value::Number(iat.into()));
    }
    if let Some(nbf) = input.not_before_unix {
        payload.insert("nbf".to_string(), Value::Number(nbf.into()));
    }
    if let Some(exp) = input.expires_at_unix {
        payload.insert("exp".to_string(), Value::Number(exp.into()));
    }
    if let Some(types) = crate::registered_claims::issuance_types(input.vct.as_deref(), input.credential_types.as_ref())? {
        let mut projected = crate::guard_json::JsonValueOwner::new(
            serde_json::to_value(&types).map_err(|_| IetfSdJwtVcError::InvalidInput)?,
        );
        payload.extend(core::mem::take(projected.as_object_mut().ok_or(IetfSdJwtVcError::InvalidInput)?));
    }
    if let Some(cnf) = &input.confirmation_jwk {
        payload.insert(
            "cnf".to_string(),
            crate::project_claims::confirmation_claim(cnf.as_jwk())?,
        );
    }

    let Some(JsonKind::ObjectValue(object)) = &transformed_claims.kind else {
        return Err(IetfSdJwtVcError::InvalidInput);
    };
    for member in &object.members {
        if payload.contains_key(member.name.as_ref()) {
            return Err(IetfSdJwtVcError::ReservedClaimKey);
        }
        payload.insert(
            member.name.as_ref().to_owned(),
            member.value.to_json_value(),
        );
    }

    let payload = payload.into_value();
    let json = crate::disclosure_json::encode_value(&payload)?;
    let raw: &serde_json::value::RawValue =
        serde_json::from_slice(&json).map_err(|_| IetfSdJwtVcError::Serialization)?;
    let issuer_signed_jwt = encode_signed_jwt_with_header_options(
        &raw,
        issuer_jwk,
        issuer_private_key,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_string())),
    )
    .map_err(|_| IetfSdJwtVcError::Signature)?;

    let disclosures = ctx.disclosures.iter().map(|r| r.encoded.clone()).collect();

    let artifact = SdJwtArtifact {
        issuer_signed_jwt,
        disclosures,
        kb_jwt: None,
        records: core::mem::take(&mut ctx.disclosures),
    };
    validate_artifact(&artifact, IetfSdJwtVcError::InvalidCompactFormat)?;
    Ok(artifact)
}

/// Verifies an RFC 9901 SD-JWT and any required holder key binding.
pub fn verify_rfc9901_sd_jwt(
    artifact: &SdJwtArtifact,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    temporal_policy: &IetfSdJwtTemporalPolicy,
    kb_verify: Option<KbJwtVerifyParams<'_>>,
) -> Result<VerifiedRfc9901, IetfSdJwtVcError> {
    verify_rfc9901_sd_jwt_with(
        artifact,
        issuer_jwk,
        issuer_public_key,
        temporal_policy,
        kb_verify,
        process_sd_jwt_disclosures,
    )
}

fn verify_rfc9901_sd_jwt_with(
    artifact: &SdJwtArtifact,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    temporal_policy: &IetfSdJwtTemporalPolicy,
    kb_verify: Option<KbJwtVerifyParams<'_>>,
    process: impl FnOnce(
        &Value,
        &[String],
    ) -> Result<crate::process_disclosures::ProcessedSdJwt, IetfSdJwtVcError>,
) -> Result<VerifiedRfc9901, IetfSdJwtVcError> {
    // Validate every caller-supplied policy bound before any signature work.
    temporal_policy.validate()?;
    if let Some(kb) = kb_verify.as_ref() {
        validate_kb_verify_params(kb)?;
    }
    validate_artifact(artifact, IetfSdJwtVcError::InvalidCompactFormat)?;
    let guarded_payload: LegacyJsonValue = decode_verify_jwt_signature_only_with_header_validation(
        &artifact.issuer_signed_jwt,
        issuer_jwk,
        issuer_public_key,
        &JwtHeaderValidationOptions::new(false, false, &["dc+sd-jwt"]),
    )
    .map_err(|_| IetfSdJwtVcError::Verification)?;
    let mut payload = crate::guard_json::JsonValueOwner::new(guarded_payload.to_json_value());
    drop(guarded_payload);

    let payload_obj = payload.as_object().ok_or(IetfSdJwtVcError::InvalidInput)?;

    // RFC 9901 §§3.3, 4.1.2, 4.3, and 7.3 require an SD-JWT+KB when
    // key binding is required. The issuer-signed `cnf` claim is an immutable
    // signal that this credential is holder-bound; allowing verification with
    // neither KB-JWT nor verification policy would make a stripped
    // presentation replayable (CVE-2026-77456).
    let binding = select_key_binding(
        payload_obj.contains_key("cnf"),
        artifact.kb_jwt.as_deref(),
        kb_verify,
    )?;
    if let Some((_, kb)) = &binding {
        validate_confirmation_key(payload_obj, kb)?;
    }

    let mut processed = process(&payload, &artifact.disclosures)?;
    validate_credential_temporal_claims(&payload, &processed.resolved, temporal_policy)?;

    if let Some((kb_jwt, kb)) = binding {
        let guarded_kb: LegacyJsonValue = decode_verify_jwt_signature_only_with_header_validation(
            kb_jwt,
            kb.holder_jwk,
            kb.holder_public_key,
            &JwtHeaderValidationOptions::new(false, false, &["kb+jwt"]),
        )
        .map_err(|_| IetfSdJwtVcError::Verification)?;
        let kb_payload = crate::guard_json::JsonValueOwner::new(guarded_kb.to_json_value());
        drop(guarded_kb);

        let compact_without_kb = Zeroizing::new(compact_without_key_binding(
            &artifact.issuer_signed_jwt,
            &artifact.disclosures,
        )?);

        // RFC 9901 binds `sd_hash` to the SD-JWT's declared `_sd_alg`.
        // Parsing the issuer claim here prevents this verification path from
        // silently diverging if another registered hash is added later.
        let hash_algorithm = crate::issue::parse_sd_alg(payload_obj)?;
        let expected_sd_hash = Zeroizing::new(hash_algorithm.digest_b64url(&compact_without_kb));
        let aud = kb_payload
            .get("aud")
            .and_then(Value::as_str)
            .ok_or(IetfSdJwtVcError::InvalidInput)?;
        let nonce = kb_payload
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or(IetfSdJwtVcError::InvalidInput)?;
        let iat = kb_payload
            .get("iat")
            .and_then(Value::as_u64)
            .ok_or(IetfSdJwtVcError::InvalidInput)?;
        let sd_hash = kb_payload
            .get("sd_hash")
            .and_then(Value::as_str)
            .ok_or(IetfSdJwtVcError::InvalidInput)?;

        validate_kb_jwt_time(
            iat,
            kb.now_unix,
            kb.max_iat_age_seconds,
            kb.max_future_iat_skew_seconds,
        )?;

        validate_binding_context(
            [aud.as_bytes(), nonce.as_bytes(), sd_hash.as_bytes()],
            [
                kb.expected_audience.as_bytes(),
                kb.expected_nonce.as_bytes(),
                expected_sd_hash.as_bytes(),
            ],
        )?;
    }

    let provided_disclosures = processed
        .disclosures
        .iter()
        .map(|disclosure| disclosure.to_json_array())
        .collect();
    Ok(VerifiedRfc9901 {
        payload: payload.take(),
        resolved_payload: core::mem::take(&mut processed.resolved),
        provided_disclosures,
    })
}

fn select_key_binding<Jwt, Policy>(
    issuer_bound: bool,
    jwt: Option<Jwt>,
    policy: Option<Policy>,
) -> Result<Option<(Jwt, Policy)>, IetfSdJwtVcError> {
    match (issuer_bound, jwt, policy) {
        (true, Some(jwt), Some(policy)) => Ok(Some((jwt, policy))),
        (false, None, None) => Ok(None),
        _ => Err(IetfSdJwtVcError::MissingKeyBinding),
    }
}

fn validate_binding_context(
    [audience, nonce, sd_hash]: [&[u8]; 3],
    [expected_audience, expected_nonce, expected_sd_hash]: [&[u8]; 3],
) -> Result<(), IetfSdJwtVcError> {
    if !constant_time_equal(audience, expected_audience)
        || !constant_time_equal(nonce, expected_nonce)
        || !constant_time_equal(sd_hash, expected_sd_hash)
    {
        return Err(IetfSdJwtVcError::Verification);
    }
    Ok(())
}

/// Serializes `<issuer-jwt>~<disclosure>~...~` for the KB-JWT `sd_hash` input.
fn compact_without_key_binding(
    issuer_signed_jwt: &str,
    disclosures: &[String],
) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
    let capacity = compact_capacity(issuer_signed_jwt, disclosures, None)?;
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    out.push_str(issuer_signed_jwt);
    out.push('~');
    for disclosure in disclosures {
        out.push_str(disclosure);
        out.push('~');
    }
    Ok(out)
}

/// Reject vacuous or unbounded KB-JWT verification policy.
fn validate_kb_verify_params(kb: &KbJwtVerifyParams<'_>) -> Result<(), IetfSdJwtVcError> {
    if kb.expected_audience.is_empty()
        || kb.expected_nonce.is_empty()
        || kb.now_unix == 0
        || kb.max_iat_age_seconds == 0
        || kb.max_iat_age_seconds > MAX_KB_JWT_AGE_SECONDS
        || kb.max_future_iat_skew_seconds > MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS
    {
        return Err(IetfSdJwtVcError::Verification);
    }
    Ok(())
}

/// Return whether an explicit disclosure path targets a registered claim that
/// must stay in the issuer payload, or any member nested beneath it.
fn json_path_targets_registered_claim(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("$.") else {
        return false;
    };
    let top_level_name = rest.split(['.', '[']).next().unwrap_or(rest);
    is_non_selectively_disclosable_claim(top_level_name) || is_issuer_owned_claim(top_level_name)
}

fn validate_kb_jwt_time(
    iat: u64,
    now: u64,
    max_age: u64,
    future_skew: u64,
) -> Result<(), IetfSdJwtVcError> {
    if now == 0
        || max_age == 0
        || max_age > MAX_KB_JWT_AGE_SECONDS
        || future_skew > MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS
    {
        return Err(IetfSdJwtVcError::Verification);
    }

    // RFC 9901 §4.3 requires `iat`; §7.3 requires validation within an
    // acceptable time window. Checked arithmetic makes hostile NumericDate
    // values fail closed instead of wrapping policy bounds.
    let latest_iat = now
        .checked_add(future_skew)
        .ok_or(IetfSdJwtVcError::Verification)?;
    let stale_after = iat
        .checked_add(max_age)
        .ok_or(IetfSdJwtVcError::Verification)?;

    if iat > latest_iat || stale_after < now {
        return Err(IetfSdJwtVcError::Verification);
    }

    Ok(())
}

fn validate_confirmation_key(
    payload: &Map<String, Value>,
    kb: &KbJwtVerifyParams<'_>,
) -> Result<(), IetfSdJwtVcError> {
    let confirmation_jwk = payload
        .get("cnf")
        .and_then(Value::as_object)
        .and_then(|confirmation| confirmation.get("jwk"))
        .ok_or(IetfSdJwtVcError::MissingKeyBinding)?;
    let confirmation_jwk = ProtectedJwk::try_from(
        <Jwk as serde::Deserialize>::deserialize(confirmation_jwk)
            .map_err(|_| IetfSdJwtVcError::Verification)?,
    )
    .map_err(|_| IetfSdJwtVcError::Verification)?;
    let confirmation_public_key = Zeroizing::new(
        confirmation_jwk
            .as_jwk()
            .public_key_bytes()
            .map_err(|source| {
                IetfSdJwtVcError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                        source.reason(),
                        IetfSdJwtVcError::Verification.into(),
                    ),
                )
            })?,
    );
    let supplied_jwk_public_key =
        Zeroizing::new(kb.holder_jwk.public_key_bytes().map_err(|source| {
            IetfSdJwtVcError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    source.reason(),
                    IetfSdJwtVcError::Verification.into(),
                ),
            )
        })?);

    // RFC 9901 §§4.1.2 and 7.3 require the KB-JWT signature key to be the
    // holder key carried by (or referenced from) the issuer-signed SD-JWT.
    // Checking both representations prevents a caller from pairing an
    // attacker-controlled JWK with unrelated raw verification bytes.
    if !same_jwk_key_profile(confirmation_jwk.as_jwk(), kb.holder_jwk)
        || confirmation_public_key.as_slice() != kb.holder_public_key
        || supplied_jwk_public_key.as_slice() != kb.holder_public_key
    {
        return Err(IetfSdJwtVcError::Verification);
    }

    Ok(())
}

fn same_jwk_key_profile(left: &Jwk, right: &Jwk) -> bool {
    match (left, right) {
        (Jwk::Ec(left), Jwk::Ec(right)) => left.kty == right.kty && left.crv == right.crv,
        (Jwk::Okp(left), Jwk::Okp(right)) => left.kty == right.kty && left.crv == right.crv,
        (Jwk::Akp(left), Jwk::Akp(right)) => left.kty == right.kty && left.alg == right.alg,
        _ => false,
    }
}
