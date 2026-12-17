// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Registered top-level claims that must stay in the issuer-signed payload.

use crate::{SdJwtEnvelopeError, VerifiedSdJwt, MAX_SD_JWT_EXPECTED_CLAIM_BYTES};
pub use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtVcTypeClaims;
use serde::Deserialize;
use serde_json::Value;

/// Maximum additional types accepted per credential, independent of JWT size.
pub const MAX_SD_JWT_VC_ALIASES: usize = 64;

// Collision resistance depends on the issuer's namespace. Preserve the exact
// identifier, including case, instead of applying URL normalization.
fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SD_JWT_EXPECTED_CLAIM_BYTES
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Validate the generated type projection before signing or matching it.
/// An empty protobuf list represents an absent optional claim.
pub fn validate_sd_jwt_vc_types(types: &SdJwtVcTypeClaims) -> Result<(), SdJwtEnvelopeError> {
    if !valid_identifier(&types.vct)
        || types.aka_vcts.len() > MAX_SD_JWT_VC_ALIASES
        || types
            .aka_vcts
            .iter()
            .any(|alias| !valid_identifier(alias) || alias == &types.vct)
    {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    Ok(())
}

pub(crate) fn project_types(payload: &Value) -> Result<SdJwtVcTypeClaims, SdJwtEnvelopeError> {
    // Protobuf repeated fields do not distinguish absent from explicitly
    // empty. Check presence and bound the array before allocating a projection.
    if payload.get("aka_vcts").is_some_and(|aliases| {
        aliases
            .as_array()
            .is_none_or(|items| items.is_empty() || items.len() > MAX_SD_JWT_VC_ALIASES)
    }) {
        return Err(SdJwtEnvelopeError::InvalidIssuerJwt);
    }
    // The issuance API is strict. Select only its registered fields from
    // the larger signed payload without copying unrelated personal claims.
    let fields = ["vct", "aka_vcts"]
        .into_iter()
        .filter_map(|name| payload.get(name).map(|value| (name, value)));
    let projection = serde::de::value::MapDeserializer::<_, serde_json::Error>::new(fields);
    let types = SdJwtVcTypeClaims::deserialize(projection)
        .map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?;
    validate_sd_jwt_vc_types(&types)?;
    Ok(types)
}

/// Check the type claims in an SD-JWT VC payload without asserting authenticity.
/// Only the verified credential accessors may supply types for wallet matching.
pub fn validate_sd_jwt_vc_type_claims(payload: &Value) -> Result<(), SdJwtEnvelopeError> {
    project_types(payload).map(drop)
}

impl VerifiedSdJwt {
    /// Return only types from the authenticated issuer payload. Never use
    /// reconstructed claims or unverified routing selectors for matching.
    pub fn credential_types(&self) -> Result<SdJwtVcTypeClaims, SdJwtEnvelopeError> {
        project_types(self.issuer_payload())
    }
}

impl crate::VerifiedSdJwtCredential {
    /// Issuer-authenticated types for wallet selection, after receipt checks.
    pub fn credential_types(&self) -> Result<SdJwtVcTypeClaims, SdJwtEnvelopeError> {
        project_types(self.issuer_payload())
    }
}
