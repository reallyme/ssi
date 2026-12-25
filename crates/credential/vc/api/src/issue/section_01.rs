// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_credential_claims_core::{ClaimType, ClaimsRegistry};
use reallyme_credential::committed::issue::IssueInput as CoreIssueInput;
use reallyme_credential::committed::issue::{
    issue_credential, issue_credential_with_signer, OsSaltRng, SaltRng,
};
use reallyme_credential_audit::screen_qeaa_metadata;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use std::collections::BTreeMap;

use crypto_signer::Signer;

use crate::error::{ClaimValueErrorReason, VcApiError};
use crate::model::{
    CredentialProfile, CustomProfile, IssueCredentialRequest, IssuedAndEncoded, IssuedCredential,
    IssuerSigning, PublicFormat,
};

// Disabled encoders retain the borrowing shape but cannot be selected
// with a placeholder value when their implementation is absent.
#[cfg(feature = "jwt")]
use crate::model::JwtIssuerConfig;
#[cfg(not(feature = "jwt"))]
use core::convert::Infallible as JwtIssuerConfig;

#[cfg(feature = "ietf-sd-jwt")]
use crate::model::IetfSdJwtIssuerConfig;
#[cfg(not(feature = "ietf-sd-jwt"))]
use core::convert::Infallible as IetfSdJwtIssuerConfig;

include!("generated/section_01_models_api.rs");

include!("generated/section_01_methods_api.rs");

impl<'a> PublicEncoderConfigs<'a> {
    const fn none_impl() -> Self {
        Self {
            jwt: None,
            ietf_sd_jwt: None,
        }
    }
}

fn validate_claim_type(def_type: ClaimType, v: &LegacyJsonValue) -> Result<(), VcApiError> {
    use reallyme_ssi_proto::generated::legacy_json::__buffa::oneof::legacy_json_value::Kind;
    let kind = v.kind.as_ref();
    // JSON integer ranges overlap for nonnegative values through i64::MAX.
    let signed = match kind {
        Some(Kind::SignedValue(_)) => true,
        Some(Kind::UnsignedValue(n)) => i64::try_from(*n).is_ok(),
        _ => false,
    };
    let unsigned = v.as_u64().is_some();
    let number = signed || unsigned || matches!(kind, Some(Kind::RealValue(n)) if n.is_finite());
    let invalid_reason = match def_type {
        ClaimType::Unspecified => ClaimValueErrorReason::Unspecified,

        ClaimType::String if v.as_str().is_some() => return Ok(()),
        ClaimType::String => ClaimValueErrorReason::ExpectedString,
        ClaimType::Boolean if matches!(kind, Some(Kind::BooleanValue(_))) => return Ok(()),
        ClaimType::Boolean => ClaimValueErrorReason::ExpectedBoolean,

        ClaimType::Integer if signed || unsigned => {
            return Ok(());
        }
        ClaimType::Integer => ClaimValueErrorReason::ExpectedInteger,
        ClaimType::SignedInteger if signed => return Ok(()),
        ClaimType::SignedInteger => ClaimValueErrorReason::ExpectedSignedInteger,
        ClaimType::UnsignedInteger if unsigned => {
            return Ok(());
        }
        ClaimType::UnsignedInteger => ClaimValueErrorReason::ExpectedUnsignedInteger,

        ClaimType::Number if number => return Ok(()),
        ClaimType::Number => ClaimValueErrorReason::ExpectedNumber,
        ClaimType::Decimal if number || v.as_str().is_some() => return Ok(()),
        ClaimType::Decimal => ClaimValueErrorReason::ExpectedDecimal,
        ClaimType::Bytes if v.as_str().is_some() => return Ok(()),
        ClaimType::Bytes => ClaimValueErrorReason::ExpectedBytes,
        ClaimType::Date | ClaimType::DateTime if v.as_str().is_some() => return Ok(()),
        ClaimType::Date | ClaimType::DateTime => ClaimValueErrorReason::ExpectedDate,
        ClaimType::Null if matches!(kind, Some(Kind::NullValue(true))) => return Ok(()),
        ClaimType::Null => ClaimValueErrorReason::ExpectedNull,

        ClaimType::Object if matches!(kind, Some(Kind::ObjectValue(_))) => return Ok(()),
        ClaimType::Object => ClaimValueErrorReason::ExpectedObject,
        ClaimType::Array if v.as_array().is_some() => return Ok(()),
        ClaimType::Array => ClaimValueErrorReason::ExpectedArray,
        _ => ClaimValueErrorReason::Unspecified,
    };

    Err(VcApiError::InvalidClaimValue(invalid_reason))
}

fn validate_claims_against_registry(
    registry: &ClaimsRegistry,
    required_claim_ids: &[String],
    claims: &BTreeMap<String, LegacyJsonValue>,
) -> Result<(), VcApiError> {
    // required claims
    for req in required_claim_ids {
        if !claims.contains_key(req) {
            return Err(VcApiError::MissingRequiredClaim);
        }
    }

    // validate each claim id exists + type matches
    for (claim_id, v) in claims {
        let def = registry
            .claims
            .get(claim_id)
            .ok_or(VcApiError::ClaimsRegistry(
                identity_credential_claims_core::ClaimsError::UnknownClaim,
            ))?;

        validate_claim_type(def.claim_type, v)?;
    }

    Ok(())
}

fn issue_with_rng_impl<R: SaltRng>(
    req: IssueCredentialRequest,
    signing: &IssuerSigning,
    rng: &mut R,
    now_unix: u64,
) -> Result<IssuedCredential, VcApiError> {
    let (core_in, claims) = prepare_issue_request(req, now_unix)?;

    let issued = issue_credential(
        core_in,
        &claims,
        signing.alg,
        signing.private_key_bytes(),
        rng,
    )?;

    Ok(IssuedCredential {
        envelope: issued.envelope,
        subject_bundle: issued.subject_bundle,
    })
}

fn issue_with_signer_with_rng_impl<R: SaltRng>(
    req: IssueCredentialRequest,
    signer: &dyn Signer,
    rng: &mut R,
    now_unix: u64,
) -> Result<IssuedCredential, VcApiError> {
    let (core_in, claims) = prepare_issue_request(req, now_unix)?;

    let issued = issue_credential_with_signer(core_in, &claims, signer, rng)
        .map_err(|source| VcApiError::from_component(source, VcApiError::IssuanceFailed))?;

    Ok(IssuedCredential {
        envelope: issued.envelope,
        subject_bundle: issued.subject_bundle,
    })
}

include!("generated/section_01_operations_api.rs");

fn issue_with_os_rng_impl(
    req: IssueCredentialRequest,
    signing: &IssuerSigning,
    now_unix: u64,
) -> Result<IssuedCredential, VcApiError> {
    let mut rng = OsSaltRng;
    issue_with_rng(req, signing, &mut rng, now_unix)
}

fn issue_with_signer_with_os_rng_impl(
    req: IssueCredentialRequest,
    signer: &dyn Signer,
    now_unix: u64,
) -> Result<IssuedCredential, VcApiError> {
    let mut rng = OsSaltRng;
    issue_with_signer_with_rng(req, signer, &mut rng, now_unix)
}

fn issue_and_encode_with_rng_impl<R: SaltRng>(
    req: IssueCredentialRequest,
    signing: &IssuerSigning,
    rng: &mut R,
    now_unix: u64,
    public_format: PublicFormat,
    encoder_cfgs: PublicEncoderConfigs<'_>,
) -> Result<IssuedAndEncoded, VcApiError> {
    // Referencing disabled-format configuration preserves one API shape across
    // feature combinations without conditionally changing the function signature.
    #[cfg(not(feature = "jwt"))]
    let _ = &encoder_cfgs.jwt;

    #[cfg(not(feature = "ietf-sd-jwt"))]
    let _ = &encoder_cfgs.ietf_sd_jwt;

    let (core_in, issued_claims) = prepare_issue_request(req, now_unix)?;
    let issued = issue_credential(
        core_in,
        &issued_claims,
        signing.alg,
        signing.private_key_bytes(),
        rng,
    )?;
    let public_bytes: Result<Vec<u8>, VcApiError> = match public_format {
        PublicFormat::JwtVc => {
            #[cfg(feature = "jwt")]
            {
                let cfg = encoder_cfgs.jwt.ok_or(VcApiError::EncoderNotAvailable)?;
                let subject_id = issued
                    .envelope
                    .subject
                    .credential_subject_identifier
                    .as_ref()
                    .and_then(encoded_subject_identifier)
                    .ok_or(VcApiError::EncodingFailed)?;
                let jwt = identity_vc_jwt::encode_vc_jwt(
                    &issued.envelope,
                    &cfg.issuer_did,
                    subject_id,
                    &cfg.issuer_jwk,
                    signing.private_key_bytes(),
                    None,
                )
                .map_err(|source| VcApiError::from_component(source, VcApiError::EncodingFailed))?;
                Ok(jwt.into_bytes())
            }
            #[cfg(not(feature = "jwt"))]
            {
                Err(VcApiError::EncoderNotAvailable)
            }
        }

        PublicFormat::IetfSdJwtVc => {
            #[cfg(feature = "ietf-sd-jwt")]
            {
                let cfg = encoder_cfgs
                    .ietf_sd_jwt
                    .ok_or(VcApiError::EncoderNotAvailable)?;
                let input = ietf_sd_jwt_input_from_envelope(
                    &issued.envelope,
                    &issued_claims,
                    cfg,
                    now_unix,
                )?;
                let out = identity_vc_ietf_sd_jwt::issue_ietf_sd_jwt_vc(
                    &input,
                    &cfg.issuer_jwk,
                    signing.private_key_bytes(),
                )
                .map_err(|source| VcApiError::from_component(source, VcApiError::EncodingFailed))?;
                let mut compact = out.to_compact().map_err(|_| VcApiError::EncodingFailed)?;
                Ok(core::mem::take(&mut *compact).into_bytes())
            }
            #[cfg(not(feature = "ietf-sd-jwt"))]
            {
                Err(VcApiError::EncoderNotAvailable)
            }
        }
    };
    let public_bytes = public_bytes?;

    Ok(IssuedAndEncoded {
        public_format,
        public_bytes,
        envelope: issued.envelope,
        subject_bundle: issued.subject_bundle,
    })
}

fn issue_and_encode_with_signer_with_rng_impl<R: SaltRng>(
    req: IssueCredentialRequest,
    signer: &dyn Signer,
    rng: &mut R,
    now_unix: u64,
    public_format: PublicFormat,
    encoder_cfgs: PublicEncoderConfigs<'_>,
) -> Result<IssuedAndEncoded, VcApiError> {
    // Referencing disabled-format configuration preserves one API shape across
    // feature combinations without conditionally changing the function signature.
    #[cfg(not(feature = "jwt"))]
    let _ = &encoder_cfgs.jwt;

    #[cfg(not(feature = "ietf-sd-jwt"))]
    let _ = &encoder_cfgs.ietf_sd_jwt;

    let (core_in, issued_claims) = prepare_issue_request(req, now_unix)?;
    let issued = issue_credential_with_signer(core_in, &issued_claims, signer, rng)
        .map_err(|source| VcApiError::from_component(source, VcApiError::IssuanceFailed))?;
    let public_bytes: Result<Vec<u8>, VcApiError> = match public_format {
        PublicFormat::JwtVc => {
            #[cfg(feature = "jwt")]
            {
                let cfg = encoder_cfgs.jwt.ok_or(VcApiError::EncoderNotAvailable)?;
                let subject_id = issued
                    .envelope
                    .subject
                    .credential_subject_identifier
                    .as_ref()
                    .and_then(encoded_subject_identifier)
                    .ok_or(VcApiError::EncodingFailed)?;
                let jwt = identity_vc_jwt::encode_vc_jwt_with_signer(
                    &issued.envelope,
                    &cfg.issuer_did,
                    subject_id,
                    &cfg.issuer_jwk,
                    signer,
                    None,
                )
                .map_err(|source| VcApiError::from_component(source, VcApiError::EncodingFailed))?;
                Ok(jwt.into_bytes())
            }
            #[cfg(not(feature = "jwt"))]
            {
                Err(VcApiError::EncoderNotAvailable)
            }
        }

        PublicFormat::IetfSdJwtVc => {
            #[cfg(feature = "ietf-sd-jwt")]
            {
                let cfg = encoder_cfgs
                    .ietf_sd_jwt
                    .ok_or(VcApiError::EncoderNotAvailable)?;
                let input = ietf_sd_jwt_input_from_envelope(
                    &issued.envelope,
                    &issued_claims,
                    cfg,
                    now_unix,
                )?;
                let out = identity_vc_ietf_sd_jwt::issue_ietf_sd_jwt_vc_with_signer(
                    &input,
                    &cfg.issuer_jwk,
                    signer,
                )
                .map_err(|source| VcApiError::from_component(source, VcApiError::EncodingFailed))?;
                let mut compact = out.to_compact().map_err(|_| VcApiError::EncodingFailed)?;
                Ok(core::mem::take(&mut *compact).into_bytes())
            }
            #[cfg(not(feature = "ietf-sd-jwt"))]
            {
                Err(VcApiError::EncoderNotAvailable)
            }
        }
    };
    let public_bytes = public_bytes?;

    Ok(IssuedAndEncoded {
        public_format,
        public_bytes,
        envelope: issued.envelope,
        subject_bundle: issued.subject_bundle,
    })
}

fn issue_and_encode_with_os_rng_impl(
    req: IssueCredentialRequest,
    signing: &IssuerSigning,
    now_unix: u64,
    public_format: PublicFormat,
    encoder_cfgs: PublicEncoderConfigs<'_>,
) -> Result<IssuedAndEncoded, VcApiError> {
    let mut rng = OsSaltRng;
    issue_and_encode_with_rng(
        req,
        signing,
        &mut rng,
        now_unix,
        public_format,
        encoder_cfgs,
    )
}

fn issue_and_encode_with_signer_with_os_rng_impl(
    req: IssueCredentialRequest,
    signer: &dyn Signer,
    now_unix: u64,
    public_format: PublicFormat,
    encoder_cfgs: PublicEncoderConfigs<'_>,
) -> Result<IssuedAndEncoded, VcApiError> {
    let mut rng = OsSaltRng;
    issue_and_encode_with_signer_with_rng(
        req,
        signer,
        &mut rng,
        now_unix,
        public_format,
        encoder_cfgs,
    )
}
