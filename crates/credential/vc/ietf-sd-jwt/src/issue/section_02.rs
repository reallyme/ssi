// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::{
    SdJwtVcRegisteredClaims, SdJwtVcStatusClaim,
};

const MAX_STATUS_LIST_URI_BYTES: usize = 2_048;

impl IetfSdJwtIssueInput {
    /// Validate the issuance input and project the issuer-owned claims into the
    /// generated SD-JWT VC signing format. This projection is unsigned.
    pub fn registered_claims(&self) -> Result<SdJwtVcRegisteredClaims, IetfSdJwtVcError> {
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
    let mut registered_json = crate::guard_json::JsonValueOwner::new(
        serde_json::to_value(registered).map_err(|_| IetfSdJwtVcError::InvalidInput)?,
    );
    let registered_fields = registered_json
        .as_object_mut()
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    let mut payload = crate::guard_json::JsonObjectOwner::new();
    payload.extend(core::mem::take(registered_fields));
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

    for (k, v) in &input.public_claims {
        payload.insert(k.clone(), v.clone());
    }

    Ok(payload)
}

fn validate_issue_input(input: &IetfSdJwtIssueInput) -> Result<(), IetfSdJwtVcError> {
    if input.issuer.trim().is_empty()
        || input.issuer.len() > MAX_SD_JWT_ISSUER_BYTES
        || input.salt_len < 16
        || input.salt_len > MAX_SD_JWT_SALT_BYTES
        || input.public_claims.len() > MAX_SD_JWT_DISCLOSURES
        || input.selective_claims.len() > MAX_SD_JWT_DISCLOSURES
        || input
            .public_claims
            .len()
            .checked_add(input.selective_claims.len())
            .is_none_or(|total| total > MAX_SD_JWT_DISCLOSURES)
        || input
            .public_claims
            .values()
            .any(|value| !json_value_within_limits(value))
        || input
            .selective_claims
            .values()
            .any(|value| !json_value_within_limits(value))
    {
        return Err(IetfSdJwtVcError::InvalidInput);
    }

    if let Some(reference) = &input.status_list {
        let uri: &str = reference.uri.as_ref();
        if uri.len() > MAX_STATUS_LIST_URI_BYTES || iri_string::types::UriStr::new(uri).is_err() {
            return Err(IetfSdJwtVcError::InvalidInput);
        }
    }
    // Other status mechanisms can use the open public claim map. The Token
    // Status List mechanism uses the generated status-list reference above.
    if let Some(status) = input.public_claims.get("status") {
        if input.status_list.is_some()
            || status
                .as_object()
                .is_some_and(|object| object.contains_key("status_list"))
        {
            return Err(IetfSdJwtVcError::ReservedClaimKey);
        }
    }

    for key in SD_JWT_STRUCTURAL_CLAIMS {
        if input.public_claims.contains_key(key) || input.selective_claims.contains_key(key) {
            return Err(IetfSdJwtVcError::ReservedClaimKey);
        }
    }
    // Registered claims come only from the typed input fields, and SD-JWT VC
    // registered claims such as `status` must never become disclosable.
    if input
        .public_claims
        .keys()
        .chain(input.selective_claims.keys())
        .any(|key| is_ietf_issuer_owned_claim(key))
        || input
            .selective_claims
            .keys()
            .any(|key| is_non_selectively_disclosable_claim(key))
    {
        return Err(IetfSdJwtVcError::ReservedClaimKey);
    }

    let mut seen = BTreeSet::new();

    for key in input.public_claims.keys() {
        if key.trim().is_empty() {
            return Err(IetfSdJwtVcError::InvalidInput);
        }
        if !seen.insert(key.as_str()) {
            return Err(IetfSdJwtVcError::DuplicateClaimKey);
        }
    }

    for key in input.selective_claims.keys() {
        if key.trim().is_empty() {
            return Err(IetfSdJwtVcError::InvalidInput);
        }
        if !seen.insert(key.as_str()) {
            return Err(IetfSdJwtVcError::DuplicateClaimKey);
        }
    }

    Ok(())
}

fn build_disclosure<R: SaltRng>(
    key: &str,
    value: &Value,
    salt_len: usize,
    rng: &mut R,
) -> Result<SdJwtDisclosure, IetfSdJwtVcError> {
    let mut salt = Zeroizing::new(vec![0u8; salt_len]);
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
    claims: &Value,
    jwk: &Jwk,
    private_key: &[u8],
    jwt_type: IetfSdJwtJwtType,
) -> Result<String, IetfSdJwtVcError> {
    let json = crate::disclosure_json::encode_value(claims)?;
    let raw: &serde_json::value::RawValue =
        serde_json::from_slice(&json).map_err(|_| IetfSdJwtVcError::Serialization)?;
    encode_signed_jwt_with_header_options(
        &raw,
        jwk,
        private_key,
        &JwtHeaderEncodeOptions::new(Some(jwt_type.as_str().to_string())),
    )
    .map_err(map_jwt_error)
}

fn issue_jwt_with_typ_using_signer(
    claims: &Value,
    jwk: &Jwk,
    signer: &dyn Signer,
    jwt_type: IetfSdJwtJwtType,
) -> Result<String, IetfSdJwtVcError> {
    let json = crate::disclosure_json::encode_value(claims)?;
    let raw: &serde_json::value::RawValue =
        serde_json::from_slice(&json).map_err(|_| IetfSdJwtVcError::Serialization)?;
    encode_signed_jwt_with_signer_and_header_options(
        &raw,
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
    payload: &Map<String, Value>,
) -> Result<IetfSdJwtHashAlgorithm, IetfSdJwtVcError> {
    match payload.get("_sd_alg") {
        None => Ok(IetfSdJwtHashAlgorithm::Sha256),
        Some(Value::String(name)) if name == IetfSdJwtHashAlgorithm::Sha256.as_str() => {
            Ok(IetfSdJwtHashAlgorithm::Sha256)
        }
        Some(Value::String(_)) => Err(IetfSdJwtVcError::UnsupportedHashAlgorithm),
        Some(_) => Err(IetfSdJwtVcError::InvalidInput),
    }
}
