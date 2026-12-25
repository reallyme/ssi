// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::{
    SdJwtVcRegisteredClaims, SdJwtVcStatusClaim,
};

const MAX_STATUS_LIST_URI_BYTES: usize = 2_048;

include!("generated/section_02_methods_api.rs");

impl IetfSdJwtIssueInput {
    fn registered_claims_impl(&self) -> Result<SdJwtVcRegisteredClaims, IetfSdJwtVcError> {
        validate_issue_input(self)?;
        let confirmation = self
            .confirmation_jwk
            .as_ref()
            .map(|jwk| crate::project_claims::confirmation_projection(jwk.as_jwk()))
            .transpose()?;
        let status = self
            .status_list
            .as_ref()
            .map(|reference| SdJwtVcStatusClaim {
                status_list: reference.clone().into(),
            });
        let types = crate::registered_claims::issuance_types(
            self.vct.as_deref(),
            self.credential_types.as_ref(),
        )?;
        Ok(SdJwtVcRegisteredClaims {
            iss: self.issuer.clone().into(),
            sub: self.subject.clone().map(Into::into),
            iat: self.issued_at_unix,
            nbf: self.not_before_unix,
            exp: self.expires_at_unix,
            vct: types.as_ref().map(|claims| claims.vct.as_str().into()),
            aka_vcts: types
                .iter()
                .flat_map(|claims| claims.aka_vcts.iter())
                .map(|alias| alias.as_str().into())
                .collect(),
            cnf: confirmation.into(),
            status: status.into(),
        })
    }
}

// Both issuance strategies must use the same generated field names and
// presence semantics before adding the caller's open-ended claims.
pub(crate) fn registered_payload(
    registered: &SdJwtVcRegisteredClaims,
) -> Result<crate::guard_json::JsonObjectOwner, IetfSdJwtVcError> {
    let encoded = identity_core_primitives::encode_json::encode_guarded_json_with_limit(
        registered,
        crate::sensitive::MAX_COMPACT_SD_JWT_BYTES,
    )
    .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let mut registered_json = crate::project_claims::decode_projection(&encoded)?;
    let registered_fields = registered_json
        .as_object_mut()
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    let mut payload = crate::guard_json::JsonObjectOwner::new();
    payload.merge(core::mem::take(registered_fields))?;
    Ok(payload)
}

fn build_common_payload(
    input: &IetfSdJwtIssueInput,
) -> Result<crate::guard_json::JsonObjectOwner, IetfSdJwtVcError> {
    let registered = input.registered_claims()?;
    let mut payload = registered_payload(&registered)?;

    if let Some(binding) = &input.me_profile_merkle_binding {
        // This extension is namespaced and additive; it does not alter SD-JWT core semantics.
        insert_me_profile_merkle_binding(&mut payload, binding)?;
    }

    for member in &input.public_claims.members {
        let value = member
            .value
            .as_option()
            .ok_or(IetfSdJwtVcError::InvalidInput)?;
        payload.insert(member.name.as_ref().to_owned(), value.clone());
    }

    Ok(payload)
}

fn validate_issue_input(input: &IetfSdJwtIssueInput) -> Result<(), IetfSdJwtVcError> {
    if input.issuer.trim().is_empty()
        || input.issuer.len() > MAX_SD_JWT_ISSUER_BYTES
        || input.salt_len < 16
        || input.salt_len > MAX_SD_JWT_SALT_BYTES
        || input
            .public_claims
            .members
            .len()
            .checked_add(input.selective_claims.members.len())
            .is_none_or(|total| total > MAX_SD_JWT_DISCLOSURES)
    {
        return Err(IetfSdJwtVcError::InvalidInput);
    }

    if let Some(reference) = &input.status_list {
        let uri: &str = reference.uri.as_ref();
        if uri.len() > MAX_STATUS_LIST_URI_BYTES || iri_string::types::UriStr::new(uri).is_err() {
            return Err(IetfSdJwtVcError::InvalidInput);
        }
    }
    let mut seen = BTreeSet::new();
    for (claims, selective) in [
        (&input.public_claims, false),
        (&input.selective_claims, true),
    ] {
        for member in &claims.members {
            let key: &str = member.name.as_ref();
            let value = member
                .value
                .as_option()
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            if key.trim().is_empty() || key.len() > crate::sensitive::MAX_SD_JWT_STRING_BYTES {
                return Err(IetfSdJwtVcError::InvalidInput);
            }
            validate_claim(value, 0, &mut 0)?;
            if SD_JWT_STRUCTURAL_CLAIMS.contains(&key)
                || is_ietf_issuer_owned_claim(key)
                || (selective && is_non_selectively_disclosable_claim(key))
            {
                return Err(IetfSdJwtVcError::ReservedClaimKey);
            }
            // The typed status-list reference is the only authority for this
            // mechanism. Other status mechanisms may still use a public claim.
            if key == "status"
                && (input.status_list.is_some()
                    || matches!(&value.kind, Some(ClaimKind::ObjectValue(object)) if object.members.iter().any(|field| field.name.as_ref() == "status_list")))
            {
                return Err(IetfSdJwtVcError::ReservedClaimKey);
            }
            if !seen.insert(key) {
                return Err(IetfSdJwtVcError::DuplicateClaimKey);
            }
        }
    }
    Ok(())
}

// Validate before cloning or converting the generated graph. Unlike a JSON
// map the protobuf member sequence preserves duplicate names and absent values.
fn validate_claim(
    value: &LegacyJsonValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), IetfSdJwtVcError> {
    use crate::sensitive::{
        MAX_SD_JWT_CONTAINER_ENTRIES, MAX_SD_JWT_JSON_DEPTH, MAX_SD_JWT_JSON_NODES,
        MAX_SD_JWT_STRING_BYTES,
    };
    let invalid = || IetfSdJwtVcError::InvalidInput;
    if depth > MAX_SD_JWT_JSON_DEPTH {
        return Err(invalid());
    }
    *nodes = nodes
        .checked_add(1)
        .filter(|count| *count <= MAX_SD_JWT_JSON_NODES)
        .ok_or_else(invalid)?;
    let next = depth.checked_add(1).ok_or_else(invalid)?;
    match value.kind.as_ref().ok_or_else(invalid)? {
        ClaimKind::StringValue(text) if text.len() <= MAX_SD_JWT_STRING_BYTES => Ok(()),
        ClaimKind::BooleanValue(_)
        | ClaimKind::SignedValue(_)
        | ClaimKind::UnsignedValue(_)
        | ClaimKind::NullValue(true) => Ok(()),
        ClaimKind::RealValue(number) if number.is_finite() => Ok(()),
        ClaimKind::ArrayValue(array) if array.values.len() <= MAX_SD_JWT_CONTAINER_ENTRIES => {
            for child in &array.values {
                validate_claim(child, next, nodes)?;
            }
            Ok(())
        }
        ClaimKind::ObjectValue(object) if object.members.len() <= MAX_SD_JWT_CONTAINER_ENTRIES => {
            let mut names = BTreeSet::new();
            for member in &object.members {
                let key: &str = member.name.as_ref();
                if key.len() > MAX_SD_JWT_STRING_BYTES || !names.insert(key) {
                    return Err(invalid());
                }
                validate_claim(member.value.as_option().ok_or_else(invalid)?, next, nodes)?;
            }
            Ok(())
        }
        _ => Err(invalid()),
    }
}

fn build_disclosure<R: SaltRng>(
    key: &str,
    value: &LegacyJsonValue,
    salt_len: usize,
    rng: &mut R,
) -> Result<SdJwtDisclosure, IetfSdJwtVcError> {
    let mut salt = Zeroizing::new(Vec::new());
    let count = salt_len;
    salt.try_reserve_exact(count)
        .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
    salt.resize(count, 0u8);
    fill_nonzero_salt(rng, &mut salt)?;

    Ok(SdJwtDisclosure {
        salt_b64u: bytes_to_base64url(&salt),
        key: key.to_string(),
        value: value.clone(),
    })
}

fn fill_nonzero_salt<R: SaltRng>(rng: &mut R, salt: &mut [u8]) -> Result<(), IetfSdJwtVcError> {
    for _ in 0..8 {
        rng.fill_bytes(salt)?;
        if salt.iter().any(|b| *b != 0) {
            return Ok(());
        }
    }
    Err(IetfSdJwtVcError::InvalidInput)
}

fn issue_jwt_with_typ(
    claims: &LegacyJsonValue,
    jwk: &Jwk,
    private_key: &[u8],
    jwt_type: IetfSdJwtJwtType,
) -> Result<String, IetfSdJwtVcError> {
    encode_signed_jwt_with_header_options(
        claims,
        jwk,
        private_key,
        &JwtHeaderEncodeOptions::new(Some(jwt_type.as_str().to_string())),
    )
    .map_err(map_jwt_error)
}

fn issue_jwt_with_typ_using_signer(
    claims: &LegacyJsonValue,
    jwk: &Jwk,
    signer: &dyn Signer,
    jwt_type: IetfSdJwtJwtType,
) -> Result<String, IetfSdJwtVcError> {
    encode_signed_jwt_with_signer_and_header_options(
        claims,
        jwk,
        signer,
        &JwtHeaderEncodeOptions::new(Some(jwt_type.as_str().to_string())),
    )
    .map_err(map_jwt_error)
}

fn map_jwt_error(err: envelopes_jwt::jwt::JwtError) -> IetfSdJwtVcError {
    match err {
        envelopes_jwt::jwt::JwtError::MissingAlgorithm => IetfSdJwtVcError::MissingAlgorithm,
        envelopes_jwt::jwt::JwtError::UnsupportedAlgorithm => {
            IetfSdJwtVcError::UnsupportedAlgorithm
        }
        envelopes_jwt::jwt::JwtError::InvalidSignature => IetfSdJwtVcError::Signature,
        envelopes_jwt::jwt::JwtError::AlgorithmMismatch => IetfSdJwtVcError::UnsupportedAlgorithm,
        _ => IetfSdJwtVcError::Serialization,
    }
}

pub(crate) fn parse_sd_alg(
    payload: &LegacyJsonObject,
) -> Result<IetfSdJwtHashAlgorithm, IetfSdJwtVcError> {
    match payload.get("_sd_alg") {
        None => Ok(IetfSdJwtHashAlgorithm::Sha256),
        Some(value) if value.as_str() == Some(IetfSdJwtHashAlgorithm::Sha256.as_str()) => {
            Ok(IetfSdJwtHashAlgorithm::Sha256)
        }
        Some(value) if value.is_string() => Err(IetfSdJwtVcError::UnsupportedHashAlgorithm),
        Some(_) => Err(IetfSdJwtVcError::InvalidInput),
    }
}
