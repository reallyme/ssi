// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Registered top-level claims that must stay in the issuer-signed payload.

use crate::{SdJwtEnvelopeError, VerifiedSdJwt, MAX_SD_JWT_EXPECTED_CLAIM_BYTES};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
pub use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtVcTypeClaims;

include!("generated/credential_types_symbols_api.rs");

// Collision resistance depends on the issuer's namespace. Preserve the exact
// identifier, including case, instead of applying URL normalization.
fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SD_JWT_EXPECTED_CLAIM_BYTES
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

include!("generated/credential_types_operations_api.rs");

fn validate_sd_jwt_vc_types_impl(types: &SdJwtVcTypeClaims) -> Result<(), SdJwtEnvelopeError> {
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

pub(crate) fn project_types(
    payload: &LegacyJsonValue,
) -> Result<SdJwtVcTypeClaims, SdJwtEnvelopeError> {
    // Bound each identifier before copying it into the protected field.
    // Missing aliases are permitted, but explicit null and [] are invalid.
    let identifier = |value: &LegacyJsonValue| {
        value
            .as_str()
            .filter(|s| valid_identifier(s))
            .map(reallyme_ssi_proto::GuardedJsonString::from)
            .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)
    };
    let vct = payload
        .get("vct")
        .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let mut types = SdJwtVcTypeClaims::default().with_vct(identifier(vct)?);
    if let Some(aliases) = payload.get("aka_vcts") {
        let items = aliases
            .as_array()
            .filter(|items| !items.is_empty() && items.len() <= MAX_SD_JWT_VC_ALIASES)
            .ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?;
        types
            .aka_vcts
            .try_reserve_exact(items.len())
            .map_err(|_| SdJwtEnvelopeError::InvalidIssuerJwt)?;
        for item in items {
            types.aka_vcts.push(identifier(item)?);
        }
    }
    validate_sd_jwt_vc_types(&types)?;
    Ok(types)
}

fn validate_sd_jwt_vc_type_claims_impl(
    payload: &LegacyJsonValue,
) -> Result<(), SdJwtEnvelopeError> {
    crate::present::validate_claim_graph(payload, SdJwtEnvelopeError::InvalidIssuerJwt)?;
    project_types(payload).map(drop)
}

include!("generated/credential_types_methods_api.rs");

impl VerifiedSdJwt {
    fn credential_types_impl(&self) -> Result<SdJwtVcTypeClaims, SdJwtEnvelopeError> {
        project_types(self.issuer_payload())
    }
}

include!("generated/credential_types_providers_api.rs");

impl crate::VerifiedSdJwtCredential {
    fn credential_types_impl(&self) -> Result<SdJwtVcTypeClaims, SdJwtEnvelopeError> {
        project_types(self.issuer_payload())
    }
}
