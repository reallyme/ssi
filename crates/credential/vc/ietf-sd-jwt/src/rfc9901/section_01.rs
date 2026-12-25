// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use reallyme_ssi_proto::generated::legacy_credential::LegacySdJwtArtifact;
use std::collections::BTreeSet;

use codec_base64url::{base64url_to_bytes, bytes_to_base64url};
use crypto_sha2_256::digest as sha2_256_digest;
use envelopes_jwk::{proto_options::ProtectedJwk, Jwk};
use envelopes_jwt::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, encode_signed_jwt_with_header_options,
    JwtHeaderEncodeOptions, JwtHeaderValidationOptions,
};
use reallyme_crypto::operations::constant_time::equal as constant_time_equal;
use reallyme_crypto::{core::RngOutputKind, operations::random::fill_bytes as fill_secure_random};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::IetfSdJwtVcError;
use crate::process_disclosures::process_sd_jwt_disclosures;
use crate::registered_claims::{
    is_issuer_owned_claim, is_non_selectively_disclosable_claim, SD_JWT_STRUCTURAL_CLAIMS,
};
use crate::sensitive::{
    compact_capacity, json_value_within_limits, zeroize_json_value, zeroize_strings,
    MAX_COMPACT_SD_JWT_BYTES, MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_DISCLOSURE_BYTES,
    MAX_SD_JWT_ISSUER_BYTES, MAX_SD_JWT_JSON_BYTES, MAX_SD_JWT_STRING_BYTES,
};
use crate::validate_temporal_claims::{
    validate_credential_temporal_claims, IetfSdJwtTemporalPolicy,
};

include!("generated/section_01_models_api.rs");

include!("generated/section_01_methods_api.rs");

impl DecoyPolicy {
    fn none_impl() -> Self {
        Self {
            object_decoys: 0,
            array_decoys: 0,
        }
    }
}

include!("generated/section_01_result_api.rs");

impl fmt::Debug for Rfc9901IssueInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Rfc9901IssueInput([REDACTED])")
    }
}

impl Zeroize for Rfc9901IssueInput {
    fn zeroize(&mut self) {
        self.issuer.zeroize();
        self.confirmation_jwk.zeroize();
        if let Some(value) = &mut self.subject {
            value.zeroize();
        }
        self.subject = None;
        if let Some(value) = &mut self.vct {
            value.zeroize();
        }
        self.vct = None;
        self.credential_types = None;
        zeroize_json_value(&mut self.user_claims);
        zeroize_strings(&mut self.custom_json_paths);
    }
}

impl Drop for Rfc9901IssueInput {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Rfc9901IssueInput {}

impl Rfc9901IssueInput {
    fn new_impl(issuer: impl Into<String>, user_claims: LegacyJsonValue) -> Self {
        Self {
            issuer: issuer.into(),
            subject: None,
            issued_at_unix: None,
            not_before_unix: None,
            expires_at_unix: None,
            vct: None,
            credential_types: None,
            confirmation_jwk: None,
            user_claims,
            strategy: SelectiveDisclosureStrategy::TopLevel,
            custom_json_paths: Vec::new(),
            decoys: DecoyPolicy::none(),
        }
    }
}

impl fmt::Debug for DisclosureRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DisclosureRecord([REDACTED])")
    }
}

impl Zeroize for DisclosureRecord {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.encoded.zeroize();
        self.digest.zeroize();
    }
}

impl Drop for DisclosureRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DisclosureRecord {}

impl fmt::Debug for SdJwtArtifact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SdJwtArtifact([REDACTED])")
    }
}

impl Zeroize for SdJwtArtifact {
    fn zeroize(&mut self) {
        self.issuer_signed_jwt.zeroize();
        zeroize_strings(&mut self.disclosures);
        if let Some(value) = &mut self.kb_jwt {
            value.zeroize();
        }
        self.kb_jwt = None;
        for record in &mut self.records {
            record.zeroize();
        }
        self.records.clear();
    }
}

impl Drop for SdJwtArtifact {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SdJwtArtifact {}

impl SdJwtArtifact {
    fn to_compact_impl(&self) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
        let capacity = compact_capacity(
            &self.issuer_signed_jwt,
            &self.disclosures,
            self.kb_jwt.as_deref(),
        )?;
        let mut out = Zeroizing::new(String::new());
        out.try_reserve_exact(capacity)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        out.push_str(&self.issuer_signed_jwt);
        out.push('~');
        for disclosure in &self.disclosures {
            out.push_str(disclosure);
            out.push('~');
        }
        if let Some(kb) = &self.kb_jwt {
            out.push_str(kb);
        }
        Ok(out)
    }

    fn to_json_string_impl(&self) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
        validate_artifact(self, IetfSdJwtVcError::Serialization)?;
        identity_core_primitives::encode_json::encode_guarded_json_text(
            &LegacySdJwtArtifact::from(self),
            MAX_SD_JWT_JSON_BYTES,
        )
        .map_err(|_| IetfSdJwtVcError::Serialization)
    }

    fn from_json_string_impl(json: &str) -> Result<Self, IetfSdJwtVcError> {
        if json.len() > MAX_SD_JWT_JSON_BYTES {
            return Err(IetfSdJwtVcError::Serialization);
        }
        let wire: LegacySdJwtArtifact = buffa::DecodeOptions::new()
            .with_max_message_size(MAX_SD_JWT_JSON_BYTES)
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| IetfSdJwtVcError::Serialization)?;
        let artifact = Self::from(&wire);
        validate_artifact(&artifact, IetfSdJwtVcError::Serialization)?;
        Ok(artifact)
    }

    fn from_compact_impl(compact: &str) -> Result<Self, IetfSdJwtVcError> {
        if compact.len() > MAX_COMPACT_SD_JWT_BYTES
            || compact
                .split('~')
                .count()
                .checked_sub(2)
                .is_none_or(|count| count > MAX_SD_JWT_DISCLOSURES)
        {
            return Err(IetfSdJwtVcError::InvalidCompactFormat);
        }
        let parts: Vec<&str> = compact.split('~').collect();
        let (issuer, remainder) = parts
            .split_first()
            .ok_or(IetfSdJwtVcError::InvalidCompactFormat)?;
        let (last, middle) = remainder
            .split_last()
            .ok_or(IetfSdJwtVcError::InvalidCompactFormat)?;
        crate::frame_compact_jwt::frame_compact_jwt(issuer)?;
        if !last.is_empty() {
            crate::frame_compact_jwt::frame_compact_jwt(last)?;
        }
        if (!last.is_empty() && parts.len() < 3)
            || middle.len() > MAX_SD_JWT_DISCLOSURES
            || middle
                .iter()
                .any(|value| value.is_empty() || value.len() > MAX_SD_JWT_DISCLOSURE_BYTES)
        {
            return Err(IetfSdJwtVcError::InvalidCompactFormat);
        }
        let issuer_signed_jwt = (*issuer).to_owned();
        let disclosures = middle.iter().map(|value| (*value).to_owned()).collect();
        let kb_jwt = (!last.is_empty()).then(|| (*last).to_owned());

        Ok(Self {
            issuer_signed_jwt,
            disclosures,
            kb_jwt,
            records: Vec::new(),
        })
    }

    fn holder_presentation_by_paths_impl(
        &self,
        paths: &[String],
        kb_params: Option<KbJwtBuildParams<'_>>,
    ) -> Result<Self, IetfSdJwtVcError> {
        if self.records.is_empty() && !paths.is_empty() {
            return Err(IetfSdJwtVcError::InvalidInput);
        }

        let mut allowed_owned = BTreeSet::new();
        for p in paths {
            for dep in disclosure_dependencies(p) {
                allowed_owned.insert(dep);
            }
        }
        let allowed: BTreeSet<&str> = allowed_owned.iter().map(String::as_str).collect();
        let mut selected = Vec::new();

        for rec in &self.records {
            if allowed.contains(rec.path.as_str()) {
                selected.push(rec.encoded.clone());
            }
        }

        let mut out = Self {
            issuer_signed_jwt: self.issuer_signed_jwt.clone(),
            disclosures: selected,
            kb_jwt: None,
            records: Vec::new(),
        };

        if let Some(params) = kb_params {
            if params.audience.is_empty() || params.nonce.is_empty() || params.iat_unix == 0 {
                return Err(IetfSdJwtVcError::InvalidInput);
            }
            let compact_without_kb = Zeroizing::new(out.to_compact()?);
            let hash_algorithm = issuer_declared_hash_algorithm(&out.issuer_signed_jwt)?;
            let sd_hash_b64u = hash_algorithm.digest_b64url(&compact_without_kb);
            let claims = reallyme_ssi_proto::generated::legacy_credential::SdJwtKeyBindingClaims {
                sd_hash: sd_hash_b64u.into(),
                aud: params.audience.to_owned().into(),
                nonce: params.nonce.to_owned().into(),
                iat: params.iat_unix,
            };
            // JOSE serializes the generated claims directly into a bounded,
            // wiping buffer. No intermediate object can reorder their fields.
            let kb = encode_signed_jwt_with_header_options(
                &claims,
                params.holder_jwk,
                params.holder_private_key,
                &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_string())),
            )
            .map_err(|error| {
                IetfSdJwtVcError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                        error.reason(),
                        (IetfSdJwtVcError::Signature).into(),
                    ),
                )
            });
            out.kb_jwt = Some(kb?);
        }

        Ok(out)
    }
}

fn issuer_declared_hash_algorithm(
    issuer_signed_jwt: &str,
) -> Result<crate::IetfSdJwtHashAlgorithm, IetfSdJwtVcError> {
    let parts = crate::frame_compact_jwt::frame_compact_jwt(issuer_signed_jwt)?;
    let encoded_payload = parts.payload();
    if encoded_payload.len() > MAX_COMPACT_SD_JWT_BYTES {
        return Err(IetfSdJwtVcError::InvalidCompactFormat);
    }
    let payload_bytes = Zeroizing::new(base64url_to_bytes(encoded_payload).map_err(|error| {
        IetfSdJwtVcError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (IetfSdJwtVcError::InvalidCompactFormat).into(),
        ))
    })?);
    if payload_bytes.len() > MAX_SD_JWT_JSON_BYTES {
        return Err(IetfSdJwtVcError::InvalidCompactFormat);
    }
    let guarded: LegacyJsonValue = buffa::DecodeOptions::new()
        .with_max_message_size(MAX_SD_JWT_JSON_BYTES)
        .decode_json_from_slice(&payload_bytes)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let payload = crate::guard_json::JsonValueOwner::new(guarded);
    let result = payload
        .as_object()
        .ok_or(IetfSdJwtVcError::InvalidInput)
        .and_then(crate::issue::parse_sd_alg);
    result
}

fn validate_artifact(
    artifact: &SdJwtArtifact,
    error: IetfSdJwtVcError,
) -> Result<(), IetfSdJwtVcError> {
    if let Err(source) = compact_capacity(
        &artifact.issuer_signed_jwt,
        &artifact.disclosures,
        artifact.kb_jwt.as_deref(),
    ) {
        return Err(IetfSdJwtVcError::from_component(source, error));
    }
    let records_are_valid = artifact.records.len() <= MAX_SD_JWT_DISCLOSURES
        && artifact.records.iter().all(|record| {
            !record.path.is_empty()
                && record.path.len() <= MAX_SD_JWT_STRING_BYTES
                && !record.encoded.is_empty()
                && record.encoded.len() <= MAX_SD_JWT_DISCLOSURE_BYTES
                && !record.digest.is_empty()
                && record.digest.len() <= MAX_SD_JWT_DISCLOSURE_BYTES
        });

    if records_are_valid {
        Ok(())
    } else {
        Err(error)
    }
}
